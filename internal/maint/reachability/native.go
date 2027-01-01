package reachability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability/vpntunnel"
)

const nativeMaxTargets = 10

type nativeBatchSource interface {
	nativeTunnel() *NativeTunnel
}

// NativeTunnel configures the optional public VPN worker. The script is a
// trusted local checkout path and launches only the worker with elevated privileges.
type NativeTunnel struct {
	Script    string
	HintsPath string
}

type nativeRequest struct {
	Source    string    `json:"source"`
	Targets   []Target  `json:"targets"`
	Now       time.Time `json:"now"`
	HintsPath string    `json:"hints_path,omitempty"`
}

func nativeUnknown(source string, now time.Time, reason string) Observation {
	return unknownObservation(source, TierPrimary, source+":native", now, reason)
}

func (n *NativeTunnel) probeBatch(ctx context.Context, source string, targets []Target, now time.Time) [][]Observation {
	results := make([][]Observation, len(targets))
	request := nativeRequest{Source: source, Now: now, HintsPath: n.HintsPath}
	var selected []int
	for i, target := range targets {
		if strings.TrimSpace(target.Domain) == "" && strings.TrimSpace(target.IP) == "" {
			results[i] = []Observation{nativeUnknown(source, now, "NO_CONCRETE_HOST_FOR_PREFIX")}
			continue
		}
		if len(selected) == nativeMaxTargets {
			results[i] = []Observation{nativeUnknown(source, now, "VPN_NATIVE_TARGET_BUDGET_EXHAUSTED")}
			continue
		}
		selected = append(selected, i)
		// HOLD data belongs to the parent and never enters the privileged worker.
		target.PreviousHoldState = nil
		request.Targets = append(request.Targets, target)
	}
	if len(selected) == 0 {
		return results
	}
	result, reason := n.run(ctx, request)
	for i, index := range selected {
		if reason != "" {
			results[index] = []Observation{nativeUnknown(source, now, reason)}
		} else {
			results[index] = result[i]
		}
	}
	return results
}

func (n *NativeTunnel) run(ctx context.Context, req nativeRequest) ([][]Observation, string) {
	if !vpntunnel.Available() {
		return nil, "VPN_RUNTIME_UNAVAILABLE"
	}
	if ctx.Err() != nil {
		return nil, "VPN_NATIVE_DEADLINE"
	}
	ctx, cancel := context.WithTimeout(ctx, 105*time.Second)
	defer cancel()
	if vpntunnel.InNamespace(ctx) {
		return measureNative(ctx, req), ""
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, "VPN_WORKER_UNAVAILABLE"
	}
	script := n.Script
	if script == "" {
		script = ".github/scripts/vpn_netns_exec.sh"
	}
	args := []string{script, "--", "timeout", "--signal=TERM", "--kill-after=6s", "95s", executable, "maint", "ru-vpn-worker"}
	command := "bash"
	if os.Geteuid() != 0 {
		command, args = "sudo", append([]string{"-n", "bash"}, args...)
	}
	input, err := json.Marshal(req)
	if err != nil {
		return nil, "VPN_INVALID_WORKER_REQUEST"
	}
	cmd := exec.Command(command, args...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	// A canceled parent closes the output pipe. The wrapper's own timeout and
	// signal traps retain responsibility for its privileged namespace teardown.
	output, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, "VPN_WORKER_UNAVAILABLE"
	}
	type workerResult struct {
		rows [][]Observation
		err  error
	}
	done := make(chan workerResult, 1)
	go func() {
		var rows [][]Observation
		data, readErr := readLimited(output, 4<<20)
		_ = output.Close()
		waitErr := cmd.Wait()
		decodeErr := json.Unmarshal(data, &rows)
		done <- workerResult{rows: rows, err: errors.Join(readErr, waitErr, decodeErr)}
	}()
	select {
	case reply := <-done:
		if reply.err != nil || len(reply.rows) != len(req.Targets) {
			return nil, "VPN_WORKER_UNAVAILABLE"
		}
		for _, row := range reply.rows {
			if len(row) == 0 {
				return nil, "VPN_WORKER_UNAVAILABLE"
			}
		}
		return reply.rows, ""
	case <-ctx.Done():
		_ = output.Close()
		return nil, "VPN_NATIVE_DEADLINE"
	}
}

// RunNativeWorker runs only native VPN measurements and communicates via stdin/stdout.
func RunNativeWorker(ctx context.Context, input io.Reader, output io.Writer) error {
	raw, err := readLimited(input, 1<<20)
	if err != nil {
		return err
	}
	var req nativeRequest
	if json.Unmarshal(raw, &req) != nil || (req.Source != SourceVPNGate && req.Source != SourceObratno) ||
		len(req.Targets) == 0 || len(req.Targets) > nativeMaxTargets || req.Now.IsZero() {
		return errors.New("invalid VPN worker request")
	}
	ctx, cancel := context.WithTimeout(ctx, 85*time.Second)
	defer cancel()
	return json.NewEncoder(output).Encode(measureNative(ctx, req))
}

func measureNative(ctx context.Context, req nativeRequest) [][]Observation {
	out := make([][]Observation, len(req.Targets))
	if !vpntunnel.Available() || !vpntunnel.InNamespace(ctx) {
		for i := range out {
			out[i] = []Observation{nativeUnknown(req.Source, req.Now, "VPN_RUNTIME_OR_NAMESPACE_UNAVAILABLE")}
		}
		return out
	}
	attempts := vpntunnel.Measure(ctx, req.Source, req.HintsPath, func(ctx context.Context, network vpntunnel.Network, exit vpntunnel.ExitIdentity, host, listURL string) func(*vpntunnel.ExitReceipt) {
		results := make([]Observation, len(req.Targets))
		var wg sync.WaitGroup
		for i, target := range req.Targets {
			wg.Go(func() {
				results[i] = checkNativeTarget(ctx, req, target, network, exit, host, listURL)
			})
		}
		wg.Wait()
		return func(receipt *vpntunnel.ExitReceipt) {
			for i, obs := range results {
				out[i] = append(out[i], sealNativeObservation(obs, receipt))
			}
		}
	})
	for _, attempt := range attempts {
		if attempt.Reason == "" {
			continue
		}
		for i := range out {
			obs := nativeUnknown(req.Source, req.Now, attempt.Reason)
			if attempt.Relay != "" {
				obs.Collector += ":" + attempt.Relay
			}
			obs.EvidenceURL = attempt.ListURL
			out[i] = append(out[i], obs)
		}
	}
	return out
}

func checkNativeTarget(ctx context.Context, req nativeRequest, target Target, network vpntunnel.Network, exit vpntunnel.ExitIdentity, host, listURL string) Observation {
	vantage := VantageInfo{
		Source: req.Source, Collector: req.Source + ":native:" + host, RUASN: exit.ASN,
		OperatorName: exit.Operator, EgressIP: exit.IP, EgressCountry: exit.Country,
		EgressVerified: true, EvidenceURL: listURL,
	}
	if target.IP != "" {
		addr, err := netip.ParseAddr(target.IP)
		if err != nil || !isPublicGlobalAddr(addr.Unmap()) {
			return nativeUnknown(req.Source, req.Now, "VPN_INVALID_TARGET_IP")
		}
		target.IP = addr.Unmap().String()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ipv6Only := false
	runner := &DirectCheckRunner{Deps: DirectCheckDeps{
		LookupIPAddr: func(ctx context.Context, host string) ([]netip.Addr, error) {
			dnsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			return network.Resolver.LookupNetIP(dnsCtx, "ip", host)
		},
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !isPublicGlobalAddr(ip) {
				return nil, errors.New("invalid public target")
			}
			if ip.Is6() {
				ipv6Only = true
				return nil, errors.New("IPv6 tunnel reachability unavailable")
			}
			return network.Dialer.DialContext(ctx, "tcp4", address)
		},
	}}
	obs := runner.Execute(probeCtx, vantage, target, req.Now)
	if ipv6Only {
		obs.Status, obs.FailureLayer, obs.UnknownReason = ObsUnknown, FailureNone, "VPN_IPV6_TRANSPORT_UNAVAILABLE"
	} else if probeCtx.Err() != nil {
		obs.Status, obs.FailureLayer, obs.UnknownReason = ObsUnknown, FailureNone, "VPN_TARGET_DEADLINE"
	}
	return obs
}

func sealNativeObservation(obs Observation, receipt *vpntunnel.ExitReceipt) Observation {
	if receipt == nil || !receipt.Verifies(obs.EgressIP, obs.RUASN) {
		return nativeUnknown(obs.Source, obs.ObservedAt, "VPN_EXIT_RECEIPT_UNAVAILABLE")
	}
	obs.ControlOK = true
	obs.ExitReceipt = receipt
	obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
	return obs
}
