package vpntunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const tunnelDevice = "tun-v42"

var namespaceName = regexp.MustCompile(`^geoip-vpn-[0-9]+-[0-9]+$`)

func Available() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return runtimeAvailable(func() bool {
		tun, err := os.Stat("/dev/net/tun")
		return err == nil && tun.Mode()&os.ModeCharDevice != 0
	}, exec.LookPath, "/usr/sbin", "/sbin", "/usr/bin")
}

func runtimeAvailable(hasTun func() bool, lookup func(string) (string, error), fallbackDirs ...string) bool {
	if !hasTun() {
		return false
	}
	for _, name := range []string{"openvpn", "ip", "iptables-save", "iptables-restore", "ip6tables-save", "ip6tables-restore"} {
		if !runtimeBinaryAvailable(name, lookup, fallbackDirs) {
			return false
		}
	}
	return true
}

func runtimeBinaryAvailable(name string, lookup func(string) (string, error), fallbackDirs []string) bool {
	if _, err := lookup(name); err == nil {
		return true
	}
	for _, dir := range fallbackDirs {
		info, err := os.Stat(filepath.Join(dir, name))
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return true
		}
	}
	return false
}

// InNamespace checks the named namespace identity before any firewall operation.
func InNamespace(ctx context.Context) bool {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return false
	}
	raw, err := runCommand(ctx, "", "ip", "netns", "identify", strconv.Itoa(os.Getpid()))
	name := strings.TrimSpace(raw)
	if err != nil || !namespaceName.MatchString(name) {
		return false
	}
	active, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return false
	}
	host, err := os.Stat("/proc/1/ns/net")
	if err != nil || os.SameFile(active, host) {
		return false
	}
	named, err := os.Stat("/run/netns/" + name)
	return err == nil && os.SameFile(active, named)
}

func runCommand(ctx context.Context, input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	return string(out), err
}

func firewallRules(relay server, ipv6 bool) string {
	rules := "*filter\n:OUTPUT DROP [0:0]\n-F OUTPUT\n-A OUTPUT -o lo -j ACCEPT\n"
	if !ipv6 {
		proto := strings.TrimSuffix(relay.profile.Proto, "-client")
		rules += fmt.Sprintf("-A OUTPUT -o %s -j ACCEPT\n-A OUTPUT -d %s -p %s --dport %d -j ACCEPT\n", tunnelDevice, relay.ip, proto, relay.profile.Port)
	}
	return rules + "-A OUTPUT -j REJECT\nCOMMIT\n"
}

// withTunnel owns the subprocess and both OUTPUT policies for one attempt.
// The caller must stop using this namespace if restoring either policy fails.
func withTunnel(ctx context.Context, relay server, probe func(context.Context, *net.Dialer)) (attemptErr, cleanupErr error) {
	if !InNamespace(ctx) {
		return errors.New("isolated namespace required"), nil
	}
	dir, err := os.MkdirTemp("", "v42-openvpn-")
	if err != nil {
		return err, nil
	}
	defer os.RemoveAll(dir)
	authPath := filepath.Join(dir, "auth")
	configPath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(authPath, []byte("vpn\nvpn\n"), 0600); err != nil {
		return err, nil
	}
	config, err := vpnTunnelConfig(relay.profile, relay.ip, authPath)
	if err != nil {
		return err, nil
	}
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		return err, nil
	}
	snapshot4, err := runCommand(ctx, "", "iptables-save", "-t", "filter")
	if err != nil || snapshot4 == "" {
		return errors.New("IPv4 firewall snapshot unavailable"), nil
	}
	snapshot6, err := runCommand(ctx, "", "ip6tables-save", "-t", "filter")
	if err != nil || snapshot6 == "" {
		return errors.New("IPv6 firewall snapshot unavailable"), nil
	}
	defer func() {
		_, err4 := runCommand(context.Background(), snapshot4, "iptables-restore")
		_, err6 := runCommand(context.Background(), snapshot6, "ip6tables-restore")
		cleanupErr = errors.Join(err4, err6)
	}()
	if _, err := runCommand(ctx, firewallRules(relay, false), "iptables-restore", "--noflush"); err != nil {
		return err, nil
	}
	if _, err := runCommand(ctx, firewallRules(relay, true), "ip6tables-restore", "--noflush"); err != nil {
		return err, nil
	}

	tunnelCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(tunnelCtx, "openvpn", "--config", configPath)
	vpnTunnelSetDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return err, nil
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
		stop()
	}()
	defer func() {
		stop()
		<-done
	}()

	ready, cancel := context.WithTimeout(tunnelCtx, 15*time.Second)
	defer cancel()
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	for {
		if routeUsesTunnel(ready) {
			break
		}
		select {
		case <-ready.Done():
			return errors.New("OpenVPN tunnel route unavailable"), nil
		case <-tick.C:
		}
	}

	dialer := &net.Dialer{Timeout: 4 * time.Second, Control: vpnTunnelBindToDevice(tunnelDevice)}
	probe(tunnelCtx, dialer)
	if tunnelCtx.Err() != nil || !routeUsesTunnel(tunnelCtx) {
		return errors.New("OpenVPN tunnel lost"), nil
	}
	return nil, nil
}

func routeUsesTunnel(ctx context.Context) bool {
	route, err := runCommand(ctx, "", "ip", "-4", "route", "get", "1.1.1.1")
	f := strings.Fields(route)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return err == nil && f[i+1] == tunnelDevice
		}
	}
	return false
}
