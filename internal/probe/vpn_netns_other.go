//go:build !linux

package probe

import "fmt"

func assertIsolatedNetns(_ func(string) string) error {
	return fmt.Errorf("isolated network namespace measurement requires Linux")
}
