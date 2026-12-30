package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	maintpr "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
)

// ReviewAfterPublishOptions configures the report-driven renewal PR publisher.
type ReviewAfterPublishOptions struct {
	DataDir, ReportPath, Repo, Branch, SummaryPath, OutputPath string
	Now                                                        time.Time
}

type ClosedReviewAfterPR struct {
	ClosedAt string `json:"closedAt"`
	MergedAt string `json:"mergedAt"`
}

func commandOutput(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	return cmd.CombinedOutput()
}

func runReviewCommand(ctx context.Context, dir, name string, args ...string) error {
	out, err := commandOutput(ctx, dir, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func reviewAfterDateColumns(repoRoot, dataDir string) map[string]int {
	columns := map[string]int{}
	addColumn := func(path, colName string, header []string) {
		col, ok := reviewAfterHeaderIndex(header)[colName]
		if !ok {
			return
		}
		absPath, err := filepath.Abs(path)
		if err != nil {
			return
		}
		relPath, err := filepath.Rel(repoRoot, absPath)
		if err == nil {
			columns[filepath.ToSlash(relPath)] = col
		}
	}
	for _, f := range reviewAfterFiles {
		path := filepath.Join(dataDir, f.name)
		rows, header, err := readReviewAfterTSV(path)
		if err == nil && len(rows) >= 0 {
			addColumn(path, f.date, header)
		}
	}
	for name, column := range map[string]string{"v41-reviewed-rkn-ip-records.tsv": "CHECKED_ON"} {
		path := filepath.Join(dataDir, name)
		rows, header, err := readReviewAfterTSV(path)
		if err == nil && len(rows) >= 0 {
			addColumn(path, column, header)
		}
	}
	for _, name := range []string{"rpki-invalid-acknowledgements.tsv", "ru-blocked-fp-acknowledgements.tsv"} {
		path := filepath.Join(filepath.Dir(dataDir), "audits", name)
		rows, header, err := readReviewAfterTSV(path)
		if err == nil && len(rows) >= 0 {
			addColumn(path, "EXPIRES_ON", header)
		}
	}
	return columns
}

func reviewRows(raw []byte) ([][]string, error) {
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	rows := make([][]string, len(lines))
	for i, line := range lines {
		rows[i] = strings.Split(strings.TrimSuffix(line, "\r"), "\t")
	}
	return rows, nil
}

// ReviewAfterDateOnlyDiff verifies every modified field against the main ref.
func ReviewAfterDateOnlyDiff(ctx context.Context, dataDir, baseRef string) error {
	if baseRef == "" {
		baseRef = "origin/main"
	}
	rootOut, err := commandOutput(ctx, dataDir, "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("find review-after repository root: %w: %s", err, rootOut)
	}
	root := strings.TrimSpace(string(rootOut))
	columns := reviewAfterDateColumns(root, dataDir)
	changedOut, err := commandOutput(ctx, root, "git", "diff", "--name-only", baseRef, "--")
	if err != nil {
		return fmt.Errorf("list review-after changes: %w: %s", err, changedOut)
	}
	changed := strings.Fields(string(changedOut))
	for _, path := range changed {
		column, ok := columns[path]
		if !ok {
			return fmt.Errorf("review-after PR contains out-of-scope file %s", path)
		}
		base, err := commandOutput(ctx, root, "git", "show", baseRef+":"+path)
		if err != nil {
			return fmt.Errorf("read %s from %s: %w", path, baseRef, err)
		}
		current, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			return err
		}
		beforeRows, _ := reviewRows(base)
		afterRows, _ := reviewRows(current)
		if len(beforeRows) != len(afterRows) || len(beforeRows) == 0 {
			return fmt.Errorf("review-after diff changes row count in %s", path)
		}
		changedDate := false
		for i := range beforeRows {
			if len(beforeRows[i]) != len(afterRows[i]) || column >= len(beforeRows[i]) {
				return fmt.Errorf("review-after diff changes TSV shape in %s row %d", path, i+1)
			}
			for j := range beforeRows[i] {
				if beforeRows[i][j] != afterRows[i][j] {
					if j != column || i == 0 {
						return fmt.Errorf("review-after diff changes a non-date field in %s row %d", path, i+1)
					}
					changedDate = true
				}
			}
		}
		if !changedDate {
			return fmt.Errorf("review-after diff contains no date change in %s", path)
		}
	}
	return nil
}

// ReviewAfterClosedPRCooldown reports whether a recently closed, unmerged PR
// is still inside the standard managed-PR cooldown.
func ReviewAfterClosedPRCooldown(prs []ClosedReviewAfterPR, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, pr := range prs {
		if pr.MergedAt != "" || pr.ClosedAt == "" {
			continue
		}
		closed, err := time.Parse(time.RFC3339, pr.ClosedAt)
		if err != nil {
			return false, fmt.Errorf("invalid closed PR timestamp: %w", err)
		}
		if now.Sub(closed) >= 0 && now.Sub(closed) < maintpr.DefaultClosedPRCooldown {
			return true, nil
		}
	}
	return false, nil
}

// PublishReviewAfterPR applies the uploaded plan, checks the date-only diff,
// honors the closed-without-merge cooldown, and reconciles the dedicated PR.
func PublishReviewAfterPR(ctx context.Context, opts ReviewAfterPublishOptions) error {
	if opts.Repo == "" || strings.Count(opts.Repo, "/") != 1 {
		return fmt.Errorf("valid owner/repository required")
	}
	if opts.Branch == "" {
		opts.Branch = "chore/v42-review-after-renewal"
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if strings.TrimSpace(os.Getenv("GH_TOKEN")) == "" {
		return fmt.Errorf("GH_TOKEN is required")
	}
	if err := runReviewCommand(ctx, ".", "git", "fetch", "origin", "main"); err != nil {
		return err
	}
	// Resolve the lease explicitly: single-branch clones may not map this branch
	// to a remote-tracking ref even after an explicit fetch.
	remoteRef := "refs/heads/" + opts.Branch
	remoteRaw, err := commandOutput(ctx, ".", "git", "ls-remote", "--heads", "origin", remoteRef)
	if err != nil {
		return fmt.Errorf("resolve review-after branch lease: %w: %s", err, strings.TrimSpace(string(remoteRaw)))
	}
	remoteSHA := ""
	if fields := strings.Fields(string(remoteRaw)); len(fields) != 0 {
		if len(fields) != 2 || fields[1] != remoteRef {
			return fmt.Errorf("unexpected review-after branch lease: %s", strings.TrimSpace(string(remoteRaw)))
		}
		remoteSHA = fields[0]
	}
	if err := runReviewCommand(ctx, ".", "git", "switch", "--force-create", opts.Branch, "origin/main"); err != nil {
		return err
	}
	report, err := ApplyReviewAfterReport(opts.DataDir, opts.ReportPath)
	if err != nil {
		return err
	}
	if err := ReviewAfterDateOnlyDiff(ctx, opts.DataDir, "origin/main"); err != nil {
		return err
	}
	if report.Renewable == 0 {
		return writeReviewAfterPublishOutput(opts.OutputPath, "pr_updated=false\n")
	}
	closedRaw, err := commandOutput(ctx, ".", "gh", "pr", "list", "--repo", opts.Repo, "--state", "closed", "--head", opts.Repo[:strings.IndexByte(opts.Repo, '/')]+":"+opts.Branch, "--json", "closedAt,mergedAt")
	if err != nil {
		return fmt.Errorf("list closed review-after PRs: %w: %s", err, strings.TrimSpace(string(closedRaw)))
	}
	var closed []ClosedReviewAfterPR
	if err := json.Unmarshal(closedRaw, &closed); err != nil {
		return err
	}
	if active, err := ReviewAfterClosedPRCooldown(closed, opts.Now); err != nil {
		return err
	} else if active {
		return writeReviewAfterPublishOutput(opts.OutputPath, "pr_updated=false\n")
	}
	if err := runReviewCommand(ctx, ".", "git", "config", "user.name", "github-actions[bot]"); err != nil {
		return err
	}
	if err := runReviewCommand(ctx, ".", "git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"); err != nil {
		return err
	}
	rootOut, err := commandOutput(ctx, ".", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("find review-after repository root: %w: %s", err, strings.TrimSpace(string(rootOut)))
	}
	dateColumns := reviewAfterDateColumns(strings.TrimSpace(string(rootOut)), opts.DataDir)
	paths := make([]string, 0, len(dateColumns))
	for path := range dateColumns {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	args := append([]string{"add", "--"}, paths...)
	if err := runReviewCommand(ctx, ".", "git", args...); err != nil {
		return err
	}
	if out, err := commandOutput(ctx, ".", "git", "diff", "--cached", "--quiet"); err == nil {
		return writeReviewAfterPublishOutput(opts.OutputPath, "pr_updated=false\n")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		return fmt.Errorf("inspect staged review-after changes: %w: %s", err, out)
	}
	if err := runReviewCommand(ctx, ".", "git", "commit", "-m", "chore(maint): renew verified review-after dates"); err != nil {
		return err
	}
	if err := runReviewCommand(ctx, ".", "gh", "auth", "setup-git"); err != nil {
		return err
	}
	if err := runReviewCommand(ctx, ".", "git", "push", "--force-with-lease="+remoteRef+":"+remoteSHA, "origin", "HEAD:"+opts.Branch); err != nil {
		return err
	}
	var details []string
	for _, entry := range report.Entries {
		if entry.Status == "NEEDS_MANUAL_REVIEW" {
			details = append(details, fmt.Sprintf("- `%s` row %d: %s", entry.File, entry.Row, entry.Reason))
		}
	}
	if len(details) == 0 {
		details = []string{"- None"}
	}
	body := fmt.Sprintf("Automated review-after renewal based on the verified daily-maintenance report.\n\nRenewable rows: %d\n\nNEEDS_MANUAL_REVIEW (tracked separately in the quality-alert issue and does not block renewal auto-merge):\n%s\n\nIPv4/IPv6 coverage: unchanged. Auto-merge enabled when required checks pass.", report.Renewable, strings.Join(details, "\n"))
	prRaw, err := commandOutput(ctx, ".", "gh", "pr", "list", "--repo", opts.Repo, "--base", "main", "--head", opts.Repo[:strings.IndexByte(opts.Repo, '/')]+":"+opts.Branch, "--state", "open", "--json", "number")
	if err != nil {
		return fmt.Errorf("find open review-after PR: %w: %s", err, prRaw)
	}
	var open []struct {
		Number int `json:"number"`
	}
	if err := json.Unmarshal(prRaw, &open); err != nil {
		return err
	}
	var prNumber string
	if len(open) > 0 {
		prNumber = fmt.Sprint(open[0].Number)
		if err := runReviewCommand(ctx, ".", "gh", "pr", "edit", prNumber, "--repo", opts.Repo, "--title", "chore(maint): renew verified review-after dates", "--body", body); err != nil {
			return err
		}
	} else {
		created, err := commandOutput(ctx, ".", "gh", "pr", "create", "--repo", opts.Repo, "--base", "main", "--head", opts.Branch, "--title", "chore(maint): renew verified review-after dates", "--body", body)
		if err != nil {
			return fmt.Errorf("create review-after PR: %w: %s", err, created)
		}
		prNumber = filepath.Base(strings.TrimSpace(string(created)))
	}
	if err := runReviewCommand(ctx, ".", "gh", "pr", "merge", "--repo", opts.Repo, prNumber, "--auto", "--squash"); err != nil {
		return fmt.Errorf("enable review-after auto-merge: %w", err)
	}
	return writeReviewAfterPublishOutput(opts.OutputPath, "pr_updated=true\n")
}

func writeReviewAfterPublishOutput(path, value string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(value)
	return err
}
