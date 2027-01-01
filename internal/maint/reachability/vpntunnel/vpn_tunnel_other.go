//go:build !linux

package vpntunnel

import (
	"os/exec"
	"syscall"
)

func vpnTunnelSetDeathSignal(cmd *exec.Cmd) {}

func vpnTunnelBindToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return nil
}
