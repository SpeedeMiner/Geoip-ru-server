//go:build !windows

package upstream

import (
	"errors"
	"os"
	"syscall"
)

func checkPrivateCacheDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("HTTP metadata cache must be private to the build user")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("unable to inspect HTTP metadata cache ownership")
	}
	if int(st.Uid) != os.Getuid() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("HTTP metadata cache must be private to the build user")
	}
	return nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, serr := f.Stat()
	if serr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("invalid cache file type")
	}
	return f, nil
}
