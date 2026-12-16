//go:build windows

package upstream

import (
	"errors"
	"os"
)

func checkPrivateCacheDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("HTTP metadata cache must be private to the build user")
	}
	return nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid cache file type")
	}
	return os.Open(path)
}
