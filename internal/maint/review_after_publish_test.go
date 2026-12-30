package maint

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublishReviewAfterPRRebuildsBranchAndEnablesAutoMerge(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, ".github", "data")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	fixture := writeReviewAfterFixture(t)
	entries, err := os.ReadDir(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(fixture, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, entry.Name()), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	remote := filepath.Join(root, "remote.git")
	if err := exec.Command("git", "init", "--bare", "--initial-branch=main", remote).Run(); err != nil {
		t.Fatal(err)
	}
	git("init", "--initial-branch=main")
	git("add", ".github/data")
	git("commit", "-m", "main baseline")
	mainSHA := git("rev-parse", "HEAD")
	git("remote", "add", "origin", remote)
	git("push", "-u", "origin", "main")
	git("switch", "-c", "chore/v42-review-after-renewal")
	if err := os.WriteFile(filepath.Join(root, "stale.txt"), []byte("stale\n"), 0644); err != nil {
		t.Fatal(err)
	}
	git("add", "stale.txt")
	git("commit", "-m", "stale branch content")
	git("push", "-u", "origin", "chore/v42-review-after-renewal")
	git("switch", "main")
	checkout := filepath.Join(t.TempDir(), "checkout")
	if out, err := exec.Command("git", "clone", "--single-branch", "--branch", "main", remote, checkout).CombinedOutput(); err != nil {
		t.Fatalf("single-branch clone: %v: %s", err, out)
	}
	root = checkout
	if out, err := exec.Command("git", "-C", root, "rev-parse", "--verify", "refs/remotes/origin/chore/v42-review-after-renewal").CombinedOutput(); err == nil {
		t.Fatalf("unexpected remote-tracking branch in single-branch clone: %s", out)
	}

	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	gh := filepath.Join(binDir, "gh")
	if err := os.WriteFile(gh, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$GH_LOG\"\nif [ \"$1 $2\" = \"pr list\" ]; then\n  case \"$*\" in *closed*) echo '[]';; *open*) echo '[{\"number\":123}]';; esac\nfi\n"), 0755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "gh.log")
	t.Setenv("GH_TOKEN", "test-token")
	t.Setenv("GH_LOG", logPath)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	reportPath := filepath.Join(root, "report.json")
	report := ReviewAfterReport{Renewable: 1, NeedsManualReview: 1, Entries: []ReviewAfterEntry{
		{File: "v41-reviewed-operator-prefixes.tsv", Row: 2, ReviewAfter: "2027-02-11", ProposedReviewAfter: "2027-05-12", Status: "RENEWABLE"},
		{File: "v41-static-overrides.tsv", Row: 2, Status: "NEEDS_MANUAL_REVIEW", Reason: "fixture requires manual review"},
	}}
	if err := os.WriteFile(reportPath, mustJSON(t, report), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	if err := PublishReviewAfterPR(context.Background(), ReviewAfterPublishOptions{
		DataDir: filepath.Join(".github", "data"), ReportPath: reportPath, Repo: "owner/repo", Branch: "chore/v42-review-after-renewal", Now: time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	parent := git("--git-dir", remote, "rev-parse", "refs/heads/chore/v42-review-after-renewal^")
	if parent != mainSHA {
		t.Fatalf("published branch parent = %s, want fresh main %s", parent, mainSHA)
	}
	if _, err := os.Stat(filepath.Join(root, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("stale branch file survived rebuild: err=%v", err)
	}
	commands, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(commands), "pr merge --repo owner/repo 123 --auto --squash") || strings.Contains(string(commands), "--disable-auto") || !strings.Contains(string(commands), "fixture requires manual review") || !strings.Contains(string(commands), "tracked separately in the quality-alert issue") {
		t.Fatalf("manual review should remain visible without blocking auto-merge: %q err=%v", commands, err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReviewAfterDateColumnsAbsoluteDataDirAndMissingColumn(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, ".github", "data")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dataDir, "v41-static-overrides.tsv")
	contents := "cidr\tasn\treason\tadded_date\treview_after\n192.0.2.0/24\tAS64500\tfixture\t2026-01-01\t2027-01-01\n"
	if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	git("config", "user.name", "review-after-test")
	git("config", "user.email", "review-after@example.invalid")
	git("add", ".")
	git("commit", "-qm", "baseline")
	if err := os.WriteFile(path, []byte(strings.Replace(contents, "2027-01-01", "2027-04-01", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ReviewAfterDateOnlyDiff(context.Background(), dataDir, "HEAD"); err != nil {
		t.Fatalf("date-only change with absolute data dir rejected: %v", err)
	}

	if err := os.WriteFile(path, []byte("cidr\tasn\treason\tadded_date\n192.0.2.0/24\tAS64500\tfixture\t2026-01-01\n"), 0644); err != nil {
		t.Fatal(err)
	}
	columns := reviewAfterDateColumns(root, dataDir)
	if _, ok := columns[filepath.ToSlash(filepath.Join(".github", "data", "v41-static-overrides.tsv"))]; ok {
		t.Fatal("file with missing review_after column was included")
	}
}
