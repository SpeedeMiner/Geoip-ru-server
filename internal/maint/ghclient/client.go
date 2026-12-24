// Package ghclient contains the low-level Git and GitHub transport policies
// shared by maintenance layers.
package ghclient

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// AdmissionHTTPClient never follows redirects carrying a writer credential.
func AdmissionHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidAdmissionRepo reports whether repo is a safe owner/repository pair.
func ValidAdmissionRepo(repo string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, ch := range part {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-", ch) {
				return false
			}
		}
	}
	return true
}

// RemoteBranchSHA reads the exact head SHA for branch from remote.
func RemoteBranchSHA(git func(...string) *exec.Cmd, remote, branch string) (string, bool, error) {
	out, err := git("ls-remote", "--exit-code", "--heads", remote, "refs/heads/"+branch).Output()
	if err == nil {
		fields := strings.Fields(strings.TrimSpace(string(out)))
		if len(fields) > 0 {
			return fields[0], true, nil
		}
		return "", false, fmt.Errorf("cannot read authoritative state branch")
	}
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 2 {
		return "", false, nil
	}
	return "", false, fmt.Errorf("cannot read authoritative state branch")
}
