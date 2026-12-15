//go:build linux

package probe

import (
	"fmt"
	"os"
	"syscall"
)

func assertIsolatedNetns(getenv func(string) string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("network setup requires privilege inside the isolated namespace")
	}
	name := getenv("V41_ISOLATED_NAMESPACE")
	if !isolatedNamespaceRe.MatchString(name) {
		return fmt.Errorf("run only through the network namespace wrapper")
	}
	curInfo, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("stat current netns: %w", err)
	}
	namedInfo, err := os.Stat("/run/netns/" + name)
	if err != nil {
		return fmt.Errorf("stat named netns: %w", err)
	}
	initInfo, err := os.Stat("/proc/1/ns/net")
	if err != nil {
		return fmt.Errorf("stat init netns: %w", err)
	}
	curStat, ok1 := curInfo.Sys().(*syscall.Stat_t)
	namedStat, ok2 := namedInfo.Sys().(*syscall.Stat_t)
	initStat, ok3 := initInfo.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || !ok3 {
		return fmt.Errorf("could not inspect netns inodes")
	}
	sameNamed := curStat.Dev == namedStat.Dev && curStat.Ino == namedStat.Ino
	sameInit := curStat.Dev == initStat.Dev && curStat.Ino == initStat.Ino
	if !sameNamed || sameInit {
		return fmt.Errorf("refusing to modify the host network namespace")
	}
	return nil
}
