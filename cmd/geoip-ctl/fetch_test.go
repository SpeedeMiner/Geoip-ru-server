package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDownloadPositionalBeforeFlags(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tg.txt")
	if err := os.WriteFile(p, []byte("149.154.160.0/20\n2001:67c:4e8::/48\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"validate", "download", p, "--telegram"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("positional-first failed: code=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"validate", "download", "--telegram", p}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("flag-first failed: code=%d stderr=%s", code, errBuf.String())
	}
	bad := filepath.Join(dir, "bad.html")
	_ = os.WriteFile(bad, []byte("<html>nope</html>"), 0o644)
	errBuf.Reset()
	if code := run([]string{"validate", "download", bad, "--telegram"}, &out, &errBuf); code == exitOK || !strings.Contains(errBuf.String(), "invalid upstream") {
		t.Fatalf("expected invalid upstream error, got code=%d stderr=%s", code, errBuf.String())
	}
}

func TestValidateDownloadIANA(t *testing.T) {
	for _, family := range []int{4, 6} {
		t.Run(fmt.Sprint(family), func(t *testing.T) {
			minPriv, minPub := 15, 4
			prefix := func(i int) string { return fmt.Sprintf("192.0.2.%d/32", i) }
			wrong := "2001:db8::1/128"
			if family == 6 {
				minPriv, minPub = 10, 6
				prefix = func(i int) string { return fmt.Sprintf("2001:db8::%x/128", i) }
				wrong = "192.0.2.1/32"
			}
			header := "Address Block,Globally Reachable\n"
			registry := func(priv, pub int) string {
				var b strings.Builder
				b.WriteString(header)
				for i := 0; i < priv; i++ {
					fmt.Fprintf(&b, "%s,False\n", prefix(i))
				}
				for i := 0; i < pub; i++ {
					fmt.Fprintf(&b, "%s,True [1]\n", prefix(100+i))
				}
				return b.String()
			}
			valid := registry(minPriv, minPub)
			for _, tc := range []struct {
				name string
				csv  string
				ok   bool
			}{
				{"exact minimum", valid, true},
				{"too few non-global", registry(minPriv-1, minPub), false},
				{"too few global", registry(minPriv, minPub-1), false},
				{"duplicate does not count", registry(minPriv-1, minPub) + prefix(0) + ",False\n", false},
				{"wrong family", valid + wrong + ",False\n", false},
				{"invalid CIDR", valid + "not-a-prefix,False\n", false},
				{"invalid status", valid + prefix(200) + ",maybe\n", false},
				{"malformed row", valid + prefix(200) + "\n", false},
				{"conflicting status", valid + prefix(0) + ",True\n", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					p := filepath.Join(t.TempDir(), "iana.csv")
					if err := os.WriteFile(p, []byte(tc.csv), 0o600); err != nil {
						t.Fatal(err)
					}
					var out, stderr bytes.Buffer
					code := run([]string{"validate", "download", p, "--iana", fmt.Sprint(family), "--as-of", "2026-12-15"}, &out, &stderr)
					if (code == exitOK) != tc.ok {
						t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
					}
					if tc.ok && !strings.Contains(out.String(), fmt.Sprintf("validated %d non-global and %d reachable prefixes", minPriv, minPub)) {
						t.Fatalf("unexpected output: %s", out.String())
					}
				})
			}
		})
	}
	p := filepath.Join(t.TempDir(), "iana.csv")
	if err := os.WriteFile(p, []byte("Address Block,Globally Reachable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"0", "5"} {
		var out, stderr bytes.Buffer
		if code := run([]string{"validate", "download", "--iana", family, p}, &out, &stderr); code == exitOK {
			t.Fatalf("invalid IANA family %s accepted", family)
		}
	}
}
