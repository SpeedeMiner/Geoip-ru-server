package main

import (
	"flag"
	"testing"
)

func TestBudgetSecondsFlagDefaultAndExplicitValue(t *testing.T) {
	t.Run("default preserves profile budget", func(t *testing.T) {
		fs := flag.NewFlagSet("maint asn-audit", flag.ContinueOnError)
		budget := addBudgetSecondsFlag(fs)
		if err := fs.Parse(nil); err != nil {
			t.Fatal(err)
		}
		if *budget != 0 {
			t.Fatalf("default budget = %d, want 0", *budget)
		}
	})

	t.Run("explicit value is forwarded", func(t *testing.T) {
		fs := flag.NewFlagSet("maint asn-audit", flag.ContinueOnError)
		budget := addBudgetSecondsFlag(fs)
		if err := fs.Parse([]string{"--budget-seconds", "540"}); err != nil {
			t.Fatal(err)
		}
		if *budget != 540 {
			t.Fatalf("explicit budget = %d, want 540", *budget)
		}
	})
}
