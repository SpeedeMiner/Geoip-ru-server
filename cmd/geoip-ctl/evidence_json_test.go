package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestEvidenceJSON(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"null", 0}, {"false", 0}, {"{\"query\":\"AS262254\"}\n", 0},
		{"", 1}, {"{} []", 1}, {"{\"query\":}", 1},
	} {
		file := filepath.Join(t.TempDir(), "response.json")
		if err := os.WriteFile(file, []byte(tc.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := runValidateEvidenceJSON([]string{file}, io.Discard); code != tc.want {
			t.Fatalf("%q: got %d, want %d", tc.raw, code, tc.want)
		}
	}
}
