package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	mainthealth "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/health"
	maintplanning "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/planning"
	maintpr "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

func runMaint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: geoip-ctl maint <state-sync|health|quality-alert|review-schedule|verify-review-dates|publish-review-after-pr|dns-bgp-audit|ru-blocked-fp-audit|prepare-discovery-inputs|asn-audit|asn-admission|actions|admission-pr> [subcommand] [flags]")
		return exitIOError
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "ru-vpn-worker":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if len(rest) != 0 {
			return exitIOError
		}
		if err := reachability.RunNativeWorker(ctx, os.Stdin, stdout); err != nil {
			fmt.Fprintln(stderr, err)
			return exitIOError
		}
		return exitOK
	case "findings":
		if len(rest) == 0 || rest[0] != "enqueue-positive-discovery" {
			fmt.Fprintln(stderr, "usage: geoip-ctl maint findings enqueue-positive-discovery --shadow <v42-known-shadow.json> --findings-state <v42-findings-state.json> --data-dir .github/data")
			return exitIOError
		}
		fs := flag.NewFlagSet("maint findings enqueue-positive-discovery", flag.ContinueOnError)
		fs.SetOutput(stderr)
		shadow := fs.String("shadow", "", "known ASN discovery shadow JSON")
		findings := fs.String("findings-state", "", "managed findings state JSON")
		data := fs.String("data-dir", ".github/data", "ASN policy directory")
		if err := fs.Parse(rest[1:]); err != nil || fs.NArg() != 0 || *shadow == "" || *findings == "" {
			fmt.Fprintln(stderr, "ERROR: --shadow and --findings-state are required")
			return exitIOError
		}
		count, err := maintasn.EnqueuePositiveDiscovery(*shadow, *findings, *data, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		_ = json.NewEncoder(stdout).Encode(map[string]any{"enqueued": count, "automatic_admission": false})
		return exitOK
	case "state-sync":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl maint state-sync <pull|push|merge|diff> [flags]")
			return exitIOError
		}
		mode := rest[0]
		fs := flag.NewFlagSet("maint state-sync", flag.ContinueOnError)
		fs.SetOutput(stderr)
		opts := maint.StateSyncOptions{Mode: mode}
		fs.StringVar(&opts.Repo, "repo", "", "")
		fs.StringVar(&opts.Branch, "branch", "v42-maintenance-state", "")
		fs.StringVar(&opts.StateDir, "state-dir", "", "")
		fs.StringVar(&opts.Workflow, "workflow", "", "")
		fs.StringVar(&opts.Summary, "summary", "", "")
		fs.BoolVar(&opts.DryRun, "dry-run", false, "")
		fs.StringVar(&opts.SeedResearch, "seed-research", "", "")
		fs.IntVar(&opts.MaxRetries, "max-retries", 5, "")
		fs.BoolVar(&opts.AllowCorruptedRecovery, "allow-corrupted-recovery", false, "")
		beforeDir := fs.String("before-dir", "", "")
		afterDir := fs.String("after-dir", "", "")
		fixture := fs.String("dry-run-fixture", "", "isolated state merge fixture JSON; stdout only")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		if mode == "diff" {
			if *beforeDir == "" || *afterDir == "" || *fixture != "" || opts.Repo != "" || opts.StateDir != "" || opts.Workflow != "" || opts.Summary != "" || opts.DryRun || opts.SeedResearch != "" || opts.AllowCorruptedRecovery {
				fmt.Fprintln(stderr, "ERROR: state-sync diff requires --before-dir and --after-dir only")
				return exitIOError
			}
			if err := maint.RunStateDiff(*beforeDir, *afterDir, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		if *beforeDir != "" || *afterDir != "" {
			fmt.Fprintln(stderr, "ERROR: --before-dir and --after-dir are only supported with state-sync diff")
			return exitIOError
		}
		if *fixture != "" || mode == "merge" {
			if mode != "merge" || *fixture == "" || opts.Repo != "" || opts.StateDir != "" || opts.Workflow != "" || opts.Summary != "" || opts.DryRun || opts.Branch != "v42-maintenance-state" || opts.SeedResearch != "" || opts.AllowCorruptedRecovery || opts.MaxRetries != 5 {
				fmt.Fprintln(stderr, "ERROR: state-sync merge requires --dry-run-fixture only and cannot be combined with writer/repo/state-dir flags")
				return exitIOError
			}
			if err := maintstate.RunStateMergeFixture(*fixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		if err := maint.RunStateSync(opts); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "health":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl maint health <check|recover|alert> [flags]")
			return exitIOError
		}
		op := rest[0]
		fs := flag.NewFlagSet("maint health", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", "", "")
		state := fs.String("state", "", "")
		healthPath := fs.String("health", "", "path to health.json report")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		mdOut := fs.String("md-out", "", "optional path to write health markdown report")
		mdPath := fs.String("md", "", "optional path to existing health markdown report")
		issuePlanOut := fs.String("issue-plan-out", "", "optional path to write alert issue plan JSON")
		failedLog := fs.String("failed-log", "", "optional path to failed workflow run log excerpt")
		openIssues := fs.String("open-issues-json", "", "optional path to open production-health issues JSON")
		priorRetries := fs.Int("prior-retries", 0, "prior recovery attempts already executed")
		readback := fs.Bool("readback", false, "verify parity readback after repair; fail non-zero if not HEALTHY")
		expectedGen := fs.String("expected-generation", "", "expected generation token during readback")
		recoveryRunID := fs.Int64("recovery-run-id", 0, "correlated recovery workflow run ID")
		repairFailed := fs.Bool("repair-failed", false, "mark correlated repair as failed during readback")
		nonce := fs.String("nonce", "", "unique repair dispatch nonce (<run_id>.<run_attempt>)")
		workflow := fs.String("workflow", "geoip-v41.yml", "target production workflow for recovery dispatch")
		ref := fs.String("ref", "main", "target git ref for recovery dispatch")
		dryRun := fs.Bool("dry-run", false, "evaluate without mutating state, dispatching recovery, or modifying issues")
		fixture := fs.String("dry-run-fixture", "", "isolated production health fixture JSON; stdout only")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		if *fixture != "" {
			if op != "check" || *repo != "" || *state != "" || *healthPath != "" || *out != "" || *sum != "" || *mdOut != "" || *mdPath != "" || *issuePlanOut != "" || *dryRun {
				fmt.Fprintln(stderr, "ERROR: health --dry-run-fixture supports check only and cannot be combined with repo/state/output/summary or mutating flags")
				return exitIOError
			}
			if err := maint.RunProductionHealthFixture(*fixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		switch op {
		case "check":
			if err := mainthealth.RunHealthCheckWithOptions(mainthealth.HealthCheckOptions{
				Repo:               *repo,
				StatePath:          *state,
				OutPath:            *out,
				SummaryPath:        *sum,
				MDOutPath:          *mdOut,
				IssuePlanOutPath:   *issuePlanOut,
				FailedLogPath:      *failedLog,
				OpenIssuesPath:     *openIssues,
				PriorRetries:       *priorRetries,
				Readback:           *readback,
				ExpectedGeneration: *expectedGen,
				RecoveryRunID:      *recoveryRunID,
				RepairFailed:       *repairFailed,
				DryRun:             *dryRun,
			}); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		case "recover":
			res, err := mainthealth.RunHealthRecover(mainthealth.HealthRecoverOptions{
				Repo:             *repo,
				HealthPath:       *healthPath,
				StatePath:        *state,
				OutPath:          *out,
				MDOutPath:        *mdOut,
				IssuePlanOutPath: *issuePlanOut,
				SummaryPath:      *sum,
				FailedLogPath:    *failedLog,
				Nonce:            *nonce,
				Workflow:         *workflow,
				Ref:              *ref,
				DryRun:           *dryRun,
			})
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(stdout, string(b))
		case "alert":
			res, err := mainthealth.RunHealthAlert(mainthealth.HealthAlertOptions{
				Repo:             *repo,
				HealthPath:       *healthPath,
				MDPath:           *mdPath,
				IssuePlanOutPath: *issuePlanOut,
				SummaryPath:      *sum,
				DryRun:           *dryRun,
			})
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(stdout, string(b))
		default:
			fmt.Fprintf(stderr, "unknown health op %q\n", op)
			return exitIOError
		}
		return exitOK

	case "ru-blocked-fp-audit":
		fs := flag.NewFlagSet("maint ru-blocked-fp-audit", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts maint.RUBlockedFPAuditOptions
		fs.StringVar(&opts.SourceFile, "source-file", "", "local RU-BLOCKED domain list")
		fs.StringVar(&opts.ReleaseDir, "release-dir", "", "published release directory")
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "ASN policy directory")
		fs.StringVar(&opts.OutPath, "output", "", "advisory JSON report")
		fs.StringVar(&opts.SummaryPath, "summary", "", "optional step summary")
		fs.IntVar(&opts.MaxDomains, "max-domains", 150, "maximum domains per daily sample (1..1000)")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		if err := maint.RunRUBlockedFPAudit(opts); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	case "cdn-leak-audit":
		fs := flag.NewFlagSet("maint cdn-leak-audit", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts maint.CDNLeakAuditOptions
		fs.StringVar(&opts.ReleaseDir, "release-dir", "", "release directory")
		fs.StringVar(&opts.OutPath, "output", "", "output JSON")
		fs.StringVar(&opts.SummaryPath, "summary", "", "optional summary path")
		fs.IntVar(&opts.Limit, "limit", 100, "maximum overlapping CIDRs per provider")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		if err := maint.RunCDNLeakAudit(opts); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "telegram-cidr-audit":
		fs := flag.NewFlagSet("maint telegram-cidr-audit", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts maintplanning.TelegramCIDRAuditOptions
		fs.StringVar(&opts.OfficialURL, "official-url", "https://core.telegram.org/resources/cidr.txt", "official CIDR URL")
		fs.StringVar(&opts.LocalPath, "local-file", ".github/data/v41-telegram-official-cidrs.txt", "local CIDR list")
		fs.StringVar(&opts.ReleaseDir, "release-dir", "", "release directory")
		fs.StringVar(&opts.OutPath, "output", "", "output JSON")
		fs.StringVar(&opts.SummaryPath, "summary", "", "summary path")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := maintplanning.RunTelegramCIDRAudit(opts); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "quality-alert":
		fs := flag.NewFlagSet("maint quality-alert", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts mainthealth.QualityAlertOptions
		fs.StringVar(&opts.Repo, "repo", "", "GitHub repository")
		fs.StringVar(&opts.DNSBGPPath, "dns-bgp", "", "DNS/BGP audit JSON")
		fs.StringVar(&opts.RPKIPath, "rpki", "", "RPKI validity JSON")
		fs.StringVar(&opts.RPKIAcknowledgementsPath, "rpki-acknowledgements", "", "RPKI invalid acknowledgement TSV")
		fs.StringVar(&opts.OperatorOriginPath, "operator-origins", "", "operator origins JSON")
		fs.StringVar(&opts.CDNLeakPath, "cdn-leak", "", "CDN leak audit JSON")
		fs.StringVar(&opts.RUBlockedFPPath, "ru-blocked-fp", "", "optional RU-BLOCKED FP audit JSON")
		fs.StringVar(&opts.TelegramCIDRPath, "telegram-cidr", "", "Telegram CIDR audit JSON")
		fs.StringVar(&opts.ReviewSchedulePath, "review-schedule", "", "review schedule JSON")
		fs.StringVar(&opts.ReviewDatesPath, "review-dates", "", "verify-review-dates JSON")
		fs.StringVar(&opts.ResearchStatePath, "research-state", "", "ASN research state JSON")
		fs.StringVar(&opts.MaintenanceActionsStatePath, "maintenance-actions-state", "", "optional maintenance actions state JSON")
		fs.StringVar(&opts.PositiveDiscoveryPath, "positive-discovery", "", "optional known ASN discovery shadow JSON")
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "ASN policy directory")
		fs.StringVar(&opts.SummaryPath, "summary", "", "optional step summary")
		fs.BoolVar(&opts.DryRun, "dry-run", false, "evaluate without GitHub requests")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		res, err := mainthealth.RunQualityAlert(opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		if err := json.NewEncoder(stdout).Encode(res); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK
	case "operator-origin-audit":
		return runOperatorOrigin(args[1:], stderr)
	case "review-schedule":
		fs := flag.NewFlagSet("maint review-schedule", flag.ContinueOnError)
		fs.SetOutput(stderr)
		state := fs.String("state", "", "managed review state JSON (v42-review-state.json)")
		findingsState := fs.String("findings-state", "", "optional managed findings state JSON (v42-findings-state.json)")
		researchState := fs.String("research-state", "", "optional managed ASN research state JSON")
		relDir := fs.String("release-dir", "", "optional release directory containing geoip_RU.dat")
		dataDir := fs.String("data-dir", ".github/data", "data directory containing dated registries")
		asOf := fs.String("as-of", "", "optional YYYY-MM-DD or RFC3339 reference timestamp")
		maxItems := fs.Int("max-items", 25, "maximum due review items to investigate per run")
		investigate := fs.Bool("investigate", false, "perform bounded due review investigations and emit proposed actions")
		dueOnly := fs.Bool("due-only", false, "mark report as due-only daily maintenance pass")
		dryRun := fs.Bool("dry-run", false, "evaluate without persisting state updates")
		ruReachability := fs.Bool("ru-reachability", false, "enable bounded public RU reachability probing for disputed review items")
		ruVPNTunnel := fs.Bool("ru-vpn-tunnel", false, "enable native advisory RU probes in an isolated VPN namespace")
		ruProbeMaxTargets := fs.Int("ru-probe-max-targets", 10, "maximum prioritized targets for RU reachability probing")
		actionsOut := fs.String("actions-out", "", "optional path to write proposed maintenance actions JSON")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		evidence := fs.String("fixed-input-evidence", "", "trusted independent no-retention replay evidence JSON")
		evidenceSHA := fs.String("fixed-input-evidence-sha256", "", "independently trusted evidence SHA-256")
		evidenceDAT := fs.String("fixed-input-without-retention-dat", "", "verified no-retention replay DAT")
		fixture := fs.String("dry-run-fixture", "", "isolated review & deep findings fixture JSON; stdout only")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if *fixture != "" {
			if *state != "" || *findingsState != "" || *researchState != "" || *relDir != "" || *asOf != "" || *investigate || *ruVPNTunnel || *dueOnly || *dryRun || *actionsOut != "" || *out != "" || *sum != "" || *evidence != "" || *evidenceSHA != "" || *evidenceDAT != "" {
				fmt.Fprintln(stderr, "ERROR: review-schedule --dry-run-fixture is stdout-only and cannot be combined with state, output, or investigation flags")
				return exitIOError
			}
			if err := maint.RunReviewFindingsFixture(*fixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		setMaxItems := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "max-items" {
				setMaxItems = true
			}
		})
		if err := maint.RunReviewScheduleWithOptions(maint.ReviewScheduleOptions{
			FixedInputEvidence:    *evidence,
			FixedInputEvidenceSHA: *evidenceSHA,
			FixedInputDAT:         *evidenceDAT,
			DataDir:               *dataDir,
			StatePath:             *state,
			FindingsStatePath:     *findingsState,
			ResearchStatePath:     *researchState,
			ReleaseDir:            *relDir,
			OutPath:               *out,
			SummaryPath:           *sum,
			ActionsOutPath:        *actionsOut,
			AsOf:                  *asOf,
			MaxItems:              *maxItems,
			SetMaxItems:           setMaxItems,
			Investigate:           *investigate,
			DueOnly:               *dueOnly,
			DryRun:                *dryRun,
			EnableRUReachability:  *ruReachability,
			NativeTunnelEnabled:   *ruVPNTunnel,
			RUProbeMaxTargets:     *ruProbeMaxTargets,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "verify-review-dates":
		fs := flag.NewFlagSet("maint verify-review-dates", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir := fs.String("data-dir", ".github/data", "data directory containing review registries")
		withinDays := fs.Int("within-days", 60, "include dates expiring within this many days")
		extendDays := fs.Int("extend-days", 90, "days to add to verified review dates")
		apply := fs.Bool("apply", false, "write only renewals that pass origin and registration checks")
		datPath := fs.String("dat", "", "optional geoip_RU.dat used to verify routing fixtures")
		verifyRKNSnapshot := fs.Bool("verify-rkn-snapshot", false, "compare reviewed RKN IP records with the live registry snapshot")
		renewRKNChecked := fs.Bool("renew-rkn-checked", false, "renew CHECKED_ON for old records still present in the verified RKN snapshot")
		renewAcknowledgements := fs.Bool("renew-acknowledgements", false, "renew expiring acknowledgements only when their live evidence still matches")
		rknSnapshotURL := fs.String("rkn-snapshot-url", "https://registry.ctreserve.de/api/v3/snapshot/", "RKN snapshot URL")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		report, err := maint.RunReviewAfterVerification(context.Background(), maint.ReviewAfterOptions{
			DataDir: *dataDir, WithinDays: *withinDays, ExtendDays: *extendDays, Apply: *apply, DATPath: *datPath,
			VerifyRKNSnapshot: *verifyRKNSnapshot, RKNSnapshotURL: *rknSnapshotURL,
			RenewRKNChecked: *renewRKNChecked, RenewAcknowledgements: *renewAcknowledgements,
		})
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		if err := json.NewEncoder(stdout).Encode(report); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "publish-review-after-pr":
		fs := flag.NewFlagSet("maint publish-review-after-pr", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dataDir := fs.String("data-dir", ".github/data", "data directory containing review registries")
		reportPath := fs.String("report", "", "previously computed review-after report JSON")
		repo := fs.String("repo", "", "GitHub owner/repository")
		branch := fs.String("branch", "chore/v42-review-after-renewal", "dedicated review-after PR branch")
		outputPath := fs.String("output", "", "GitHub Actions output file")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || *reportPath == "" || *repo == "" {
			fmt.Fprintln(stderr, "ERROR: --report and --repo are required")
			return exitIOError
		}
		if err := maint.PublishReviewAfterPR(context.Background(), maint.ReviewAfterPublishOptions{
			DataDir: *dataDir, ReportPath: *reportPath, Repo: *repo, Branch: *branch, OutputPath: *outputPath,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "regression-fixtures":
		fs := flag.NewFlagSet("maint regression-fixtures", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dnsBGPPath := fs.String("dns-bgp", "", "DNS/BGP audit report JSON path")
		routingPath := fs.String("routing-fixtures", ".github/data/v41-routing-fixtures.tsv", "routing fixtures TSV path")
		gtPath := fs.String("ground-truth-panel", ".github/eval/v42-ground-truth-panel.tsv", "ground truth panel TSV path")
		domainsPath := fs.String("domains", ".github/data/v42-dns-audit-domains.tsv", "control domains TSV path")
		telegramPath := fs.String("telegram-feed", ".github/data/v41-telegram-official-cidrs.txt", "official Telegram CIDR feed path")
		minConf := fs.Int("min-confirmations", 2, "minimum independent release confirmations to promote a finding")
		asOf := fs.String("as-of", "", "optional RFC3339 or YYYY-MM-DD reference timestamp")
		apply := fs.Bool("apply", false, "append validated fixtures to target TSV panels")
		out := fs.String("output", "", "optional JSON output path")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || *dnsBGPPath == "" {
			fmt.Fprintln(stderr, "ERROR: --dns-bgp is required")
			return exitIOError
		}
		raw, err := os.ReadFile(*dnsBGPPath)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		var report map[string]any
		if err := json.Unmarshal(raw, &report); err != nil {
			fmt.Fprintf(stderr, "ERROR: invalid DNS/BGP report JSON: %v\n", err)
			return exitIOError
		}
		refTime := time.Now().UTC()
		if *asOf != "" {
			if t, err := time.Parse(time.RFC3339Nano, *asOf); err == nil {
				refTime = t.UTC()
			} else if t, err := time.Parse(time.DateOnly, *asOf); err == nil {
				refTime = t.UTC()
			} else {
				fmt.Fprintf(stderr, "ERROR: invalid --as-of %q\n", *asOf)
				return exitIOError
			}
		}
		opts := maint.RegressionFixtureOptions{
			MinConfirmations:     *minConf,
			AsOf:                 refTime,
			RoutingFixturesPath:  *routingPath,
			GroundTruthPanelPath: *gtPath,
			ControlDomainsPath:   *domainsPath,
			TelegramFeedPath:     *telegramPath,
			Apply:                *apply,
		}
		plan, err := maint.PlanRegressionFixtures(report, opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		if *apply {
			if err := maint.ApplyRegressionFixtures(plan, opts); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		}
		encoded, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		encoded = append(encoded, '\n')
		if *out != "" {
			if err := os.WriteFile(*out, encoded, 0o644); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		} else {
			_, _ = stdout.Write(encoded)
		}
		return exitOK

	case "dns-bgp-audit":
		fs := flag.NewFlagSet("maint dns-bgp-audit", flag.ContinueOnError)
		fs.SetOutput(stderr)
		relDir := fs.String("release-dir", "", "")
		prev := fs.String("previous-report", "", "")
		updateBaseline := fs.String("update-baseline", "", "")
		ecsSubnet := fs.String("ecs-subnet", "77.88.8.0/24", "EDNS client subnet CIDR (empty disables ECS)")
		enqueueState := fs.String("enqueue-research-state", "", "research state path for unknown DIRECT_REQUIRED FN origins")
		dataDir := fs.String("data-dir", ".github/data", "managed ASN registry directory")
		domains := fs.String("domains", "", "")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		ruReachability := fs.Bool("ru-reachability", false, "enable bounded public RU reachability probing for disputed/regressing findings")
		ruVPNTunnel := fs.Bool("ru-vpn-tunnel", false, "enable native advisory RU probes in an isolated VPN namespace")
		ruProbeMaxTargets := fs.Int("ru-probe-max-targets", 10, "maximum prioritized targets for RU reachability probing")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if err := maint.RunDNSBGPAuditWithOptions(maint.DNSBGPAuditOptions{
			EnqueueResearchStatePath: *enqueueState,
			DataDir:                  *dataDir,
			ECSSubnet:                *ecsSubnet,
			ReleaseDir:               *relDir,
			PreviousPath:             *prev,
			UpdateBaselinePath:       *updateBaseline,
			DomainsPath:              *domains,
			OutPath:                  *out,
			SummaryPath:              *sum,
			EnableRUReachability:     *ruReachability,
			NativeTunnelEnabled:      *ruVPNTunnel,
			RUProbeMaxTargets:        *ruProbeMaxTargets,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "prepare-discovery-inputs":
		fs := flag.NewFlagSet("maint prepare-discovery-inputs", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var opts maintasn.PrepareDiscoveryInputsOptions
		fs.StringVar(&opts.DataDir, "data-dir", ".github/data", "ASN policy directory")
		fs.StringVar(&opts.ReleaseDir, "release-dir", "", "release directory containing v41-riswhois-inputs.tar.gz")
		fs.StringVar(&opts.BGPBaselineIn, "bgp-baseline-in", "", "optional previous bgp_baseline_prev.json path")
		fs.StringVar(&opts.OutDir, "out-dir", "", "output directory for prepared discovery inputs")
		fs.StringVar(&opts.RIRTransfersURL, "rir-transfers-url", maintasn.DefaultRIRTransfersURL, "RIPE NCC transfers JSON URL (empty disables)")
		fs.StringVar(&opts.PublicationsCatalog, "publications-catalog", "", "optional TSV catalog of official provider publications")
		fs.IntVar(&opts.TransferWindowDays, "transfer-window-days", maintasn.DefaultTransferWindowDays, "RIR transfers lookback window in days")
		fs.DurationVar(&opts.HTTPTimeout, "http-timeout", maintasn.DefaultDiscoveryHTTPTimeout, "per-request HTTPS timeout")
		opts.Stderr = stderr
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return exitIOError
		}
		res, err := maintasn.PrepareDiscoveryInputs(opts)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		if err := json.NewEncoder(stdout).Encode(res); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "asn-audit":
		fs := flag.NewFlagSet("maint asn-audit", flag.ContinueOnError)
		caidaASRel := fs.String("caida-as-rel", "", "optional CAIDA serial-1 relationship file (.txt or .bz2)")
		bgpBaseline := fs.String("bgp-baseline", "", "optional BGP baseline routes JSON")
		bgpCurrent := fs.String("bgp-current", "", "optional current BGP routes JSON")
		rirDelegated := fs.String("rir-delegated", "", "optional delegated RIR statistics file")
		rirTransfers := fs.String("rir-transfers", "", "optional RIR transfers file")
		officialPublications := fs.String("official-publications-dir", "", "optional official provider publications directory")
		caidaMin := fs.Int("caida-min-providers", 2, "minimum distinct CAIDA seed providers")
		candidateTSV := fs.String("import-candidates", "", "import-only candidate TSV into existing state checkpoint")
		researchImported := fs.Bool("research-imported", false, "research imported candidates only, without monitoring or discovery")
		finalizeCoveredImported := fs.Bool("finalize-covered-imported", false, "record exact zero-gain shared candidate dispositions")
		maxMonitor := fs.Int("max-monitor", 0, "maximum monitored ASNs (0 means all)")
		fs.SetOutput(stderr)
		state := fs.String("state", "", "managed ASN research state JSON")
		findingsState := fs.String("findings-state", "", "managed findings state JSON")
		progress := fs.String("research-progress", "", "isolated local ASN research progress file (no managed state sync)")
		findings := fs.String("findings-progress", "", "isolated dry-run findings state copy (no managed state sync)")
		prevReport := fs.String("previous-report", "", "previous ASN audit baseline JSON")
		updateBaseline := fs.String("update-baseline", "", "path to persist updated asn_audit_prev.json baseline")
		relDir := fs.String("release-dir", "", "")
		out := fs.String("output", "", "")
		sum := fs.String("summary", "", "")
		data := fs.String("data-dir", ".github/data", "")
		seeds := fs.String("incremental-seeds", "", "shadow observation JSON")
		knownShadow := fs.Bool("incremental-known", false, "read-only known and imported ASN routing comparison")
		risDir := fs.String("incremental-ris-dir", "", "directory of RIS IPv4/IPv6 dumps")
		ipverse := fs.String("incremental-ipverse", "", "ipverse archive for known ASN discovery")
		importedState := fs.String("incremental-import-state", "", "read-only research state for due imported candidates")
		var rir stringSliceFlag
		fs.Var(&rir, "incremental-rir", "delegated RIR ASN statistics (repeatable)")
		dat := fs.String("dat", "", "")
		hard := fs.String("hard-exclusions-exact", "", "")
		offset := fs.Int("incremental-offset", 0, "")
		maxDiscovery := fs.Int("max-discovery-queries", 20, "maximum RIPE DB inverse discovery queries")
		discoveryIdle := fs.Duration("discovery-idle-interval", 7*24*time.Hour, "minimum idle discovery interval; 0 disables throttling")
		limit := fs.Int("max-research", 50, "")
		budget := addBudgetSecondsFlag(fs)
		dueRecheck := fs.Bool("due-recheck", false, "run bounded due findings/BGP recheck only")
		maxDueItems := fs.Int("max-due-items", 20, "maximum due findings to recheck per run")
		asOf := fs.String("as-of", "", "optional YYYY-MM-DD or RFC3339 reference timestamp")
		dryRun := fs.Bool("dry-run", false, "evaluate without persisting state updates")
		if err := fs.Parse(rest); err != nil {
			return exitIOError
		}
		if *caidaMin < 1 || (*caidaASRel != "" && (*knownShadow || *researchImported || *dueRecheck || *candidateTSV != "" || *seeds != "" || len(rir) != 0)) {
			fmt.Fprintln(stderr, "ERROR: CAIDA discovery requires a positive provider threshold and normal audit mode")
			return exitIOError
		}
		if (*bgpBaseline != "" || *bgpCurrent != "" || *rirDelegated != "" || *rirTransfers != "" || *officialPublications != "") && (*knownShadow || *researchImported || *dueRecheck || *candidateTSV != "" || *seeds != "" || len(rir) != 0) {
			fmt.Fprintln(stderr, "ERROR: coverage discovery feeds require normal audit mode")
			return exitIOError
		}
		if *knownShadow {
			if *state != "" || *findingsState != "" || *progress != "" || *findings != "" || *prevReport != "" || *updateBaseline != "" || *relDir != "" || *out != "" || *sum != "" || *maxMonitor != 0 || *dueRecheck || *researchImported || *candidateTSV != "" || *seeds != "" || len(rir) != 0 || *finalizeCoveredImported || *offset != 0 {
				fmt.Fprintln(stderr, "ERROR: known discovery is stdout-only and cannot modify state")
				return exitIOError
			}
			if err := maintasn.RunKnownIncrementalShadow(*data, *dat, *risDir, *ipverse, *importedState, time.Now().UTC(), stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		if *risDir != "" || *ipverse != "" || *importedState != "" {
			fmt.Fprintln(stderr, "ERROR: routing snapshot flags require --incremental-known")
			return exitIOError
		}
		if *candidateTSV != "" {
			if *state == "" || *dryRun || *researchImported || fs.NFlag() != 2 {
				fmt.Fprintln(stderr, "ERROR: --import-candidates requires only --state; import updates a local checkpoint")
				return exitIOError
			}
			total, added, err := maintasn.ImportCandidateTSV(*state, *candidateTSV, time.Now())
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			fmt.Fprintf(stdout, "Imported %d unique ASN (%d new)\n", total, added)
			return exitOK
		}
		if *researchImported && (*state == "" || *dryRun || *dueRecheck || *seeds != "" || len(rir) != 0 || *progress != "" || *findings != "" || *findingsState != "" || *updateBaseline != "") {
			fmt.Fprintln(stderr, "ERROR: --research-imported requires managed state and an advisory research-only run")
			return exitIOError
		}
		if *seeds != "" || len(rir) != 0 {
			if *state != "" || *findingsState != "" || *progress != "" || *findings != "" || *prevReport != "" || *updateBaseline != "" || *relDir != "" || *out != "" || *sum != "" || *maxMonitor != 0 || *dueRecheck {
				fmt.Fprintln(stderr, "ERROR: incremental shadow is stdout-only and has no managed state")
				return exitIOError
			}
			if err := maintasn.RunIncrementalShadow(*data, *seeds, rir, *dat, *hard, *offset, *limit, *budget, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		if *dat != "" || *hard != "" || *offset != 0 {
			fmt.Fprintln(stderr, "ERROR: incremental flags require an incremental seed source")
			return exitIOError
		}
		setMaxDue := false
		setDiscoveryIdle := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "max-due-items" {
				setMaxDue = true
			}
			if f.Name == "discovery-idle-interval" {
				setDiscoveryIdle = true
			}
		})
		if err := maint.RunASNAuditWithOptions(maint.ASNAuditOptions{
			CAIDAASRel:               *caidaASRel,
			CAIDAMinProviders:        *caidaMin,
			BGPBaselinePath:          *bgpBaseline,
			BGPCurrentPath:           *bgpCurrent,
			RIRDelegatedPath:         *rirDelegated,
			RIRTransfersPath:         *rirTransfers,
			OfficialPublicationsDir:  *officialPublications,
			StatePath:                *state,
			ResearchImported:         *researchImported,
			FinalizeCoveredImported:  *finalizeCoveredImported,
			FindingsStatePath:        *findingsState,
			ResearchProgress:         *progress,
			FindingsProgress:         *findings,
			PreviousReportPath:       *prevReport,
			UpdateBaselinePath:       *updateBaseline,
			ReleaseDir:               *relDir,
			DataDir:                  *data,
			OutPath:                  *out,
			SummaryPath:              *sum,
			MaxMonitor:               *maxMonitor,
			MaxDiscoveryQueries:      *maxDiscovery,
			SetMaxDiscovery:          true,
			DiscoveryIdleInterval:    *discoveryIdle,
			DiscoveryIdleIntervalSet: setDiscoveryIdle,
			MaxResearch:              *limit,
			BudgetSeconds:            *budget,
			DueRecheck:               *dueRecheck,
			MaxDueItems:              *maxDueItems,
			SetMaxDueItems:           setMaxDue,
			AsOf:                     *asOf,
			DryRun:                   *dryRun,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "asn-admission":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl maint asn-admission <plan|record-auth-blocked> [flags]")
			return exitIOError
		}
		op := rest[0]
		fs := flag.NewFlagSet("maint asn-admission", flag.ContinueOnError)
		fs.SetOutput(stderr)
		state := fs.String("state", "", "managed ASN research state JSON")
		audit := fs.String("audit", "", "ASN audit report JSON")
		plan := fs.String("plan", "", "admission or maintenance plan JSON")
		dataDir := fs.String("data-dir", ".github/data", "data directory containing registries")
		companyTXT := fs.String("company-txt", "geoip_RU_company_asns.txt", "root company ASNs mirror path")
		releaseDir := fs.String("release-dir", "", "optional release directory for exact coverage recomputation")
		baseSHA := fs.String("base-sha", "", "base commit SHA for plan metadata")
		branch := fs.String("branch", maintpr.ManagedAdmissionBranch, "managed admission branch name")
		maxBatchASNs := fs.Int("max-batch-asns", maintplanning.DefaultMaxAdmissionBatchASNs, "maximum ASNs per admission batch (1..25)")
		asOf := fs.String("as-of", "", "optional YYYY-MM-DD or RFC3339 reference timestamp")
		dryRun := fs.Bool("dry-run", false, "evaluate without persisting state updates")
		kind := fs.String("kind", "admission", "state kind for record-auth-blocked (admission|maintenance)")
		fixture := fs.String("dry-run-fixture", "", "isolated planning fixture JSON; stdout only")
		out := fs.String("output", "", "output admission plan JSON path")
		reason := fs.String("reason", "", "authorization failure reason")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		if *fixture != "" {
			if op != "plan" || *state != "" || *audit != "" || *plan != "" || *out != "" || *reason != "" || *baseSHA != "" || *asOf != "" || *dryRun {
				fmt.Fprintln(stderr, "ERROR: dry-run fixture cannot be combined with managed-state or output flags")
				return exitIOError
			}
			if err := maintplanning.RunPlanningFixture("admission", *fixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		setMaxBatch := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "max-batch-asns" {
				setMaxBatch = true
			}
		})
		switch op {
		case "plan":
			if err := maintplanning.RunASNAdmissionPlanWithOptions(maintplanning.ASNAdmissionPlanOptions{
				StatePath:       *state,
				AuditPath:       *audit,
				DataDir:         *dataDir,
				CompanyTXTPath:  *companyTXT,
				ReleaseDir:      *releaseDir,
				BaseSHA:         *baseSHA,
				Branch:          *branch,
				MaxBatchASNs:    *maxBatchASNs,
				SetMaxBatchASNs: setMaxBatch,
				AsOf:            *asOf,
				DryRun:          *dryRun,
				OutPath:         *out,
			}); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		case "record-auth-blocked":
			if err := maint.RecordAuthorizationBlockedWithKind(*kind, *state, *plan, *reason); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		default:
			fmt.Fprintf(stderr, "unknown asn-admission op %q\n", op)
			return exitIOError
		}
		return exitOK

	case "actions":
		if len(rest) == 0 || rest[0] != "from-reports" {
			fmt.Fprintln(stderr, "usage: geoip-ctl maint actions from-reports [flags]")
			return exitIOError
		}
		fs := flag.NewFlagSet("maint actions from-reports", flag.ContinueOnError)
		fs.SetOutput(stderr)
		state := fs.String("state", "", "managed maintenance actions state JSON")
		findingsState := fs.String("findings-state", "", "managed findings state JSON")
		researchState := fs.String("research-state", "", "managed ASN research state JSON")
		releaseDir := fs.String("release-dir", "", "published release directory for routing research")
		asnAudit := fs.String("asn-audit", "", "ASN audit or due recheck report JSON")
		fixture := fs.String("dry-run-fixture", "", "isolated planning fixture JSON; stdout only")
		review := fs.String("review", "", "review schedule report JSON")
		reviewDates := fs.String("review-dates", "", "optional verify-review-dates report JSON (for RKN freshness owner review)")
		ruBlockedFP := fs.String("ru-blocked-fp", "", "optional RU-BLOCKED FP audit report JSON")
		telegramCIDR := fs.String("telegram-cidr-audit", "", "official Telegram CIDR audit JSON")
		regressionFixtures := fs.String("regression-fixtures", "", "optional regression fixture plan JSON")
		groundTruthPanel := fs.String("ground-truth-panel", ".github/eval/v42-ground-truth-panel.tsv", "ground truth panel TSV path")
		dataDir := fs.String("data-dir", ".github/data", "data directory containing registries")
		companyTXT := fs.String("company-txt", "geoip_RU_company_asns.txt", "root company ASNs mirror path")
		baseSHA := fs.String("base-sha", "", "base commit SHA for plan metadata")
		maxActions := fs.Int("max-actions", 25, "maximum actions per planned batch (capped at 25)")
		asOf := fs.String("as-of", "", "optional YYYY-MM-DD or RFC3339 reference timestamp")
		dryRun := fs.Bool("dry-run", false, "evaluate without persisting state updates")
		out := fs.String("output", "", "output maintenance plan JSON path")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		if *fixture != "" {
			if *state != "" || *findingsState != "" || *researchState != "" || *releaseDir != "" || *asnAudit != "" || *review != "" || *reviewDates != "" || *ruBlockedFP != "" || *telegramCIDR != "" || *regressionFixtures != "" || *baseSHA != "" || *asOf != "" || *dryRun || *out != "" {
				fmt.Fprintln(stderr, "ERROR: dry-run fixture cannot be combined with managed-state or output flags")
				return exitIOError
			}
			if err := maintplanning.RunPlanningFixture("maintenance", *fixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		setMaxActions := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "max-actions" {
				setMaxActions = true
			}
		})
		if err := maint.RunMaintenanceActionsFromReportsWithOptions(maint.MaintenanceActionsOptions{
			StatePath:              *state,
			FindingsStatePath:      *findingsState,
			ResearchStatePath:      *researchState,
			ReleaseDir:             *releaseDir,
			ASNAuditPath:           *asnAudit,
			ReviewPath:             *review,
			ReviewDatesPath:        *reviewDates,
			RUBlockedFPPath:        *ruBlockedFP,
			TelegramCIDRPath:       *telegramCIDR,
			RegressionFixturesPath: *regressionFixtures,
			GroundTruthPanelPath:   *groundTruthPanel,
			DataDir:                *dataDir,
			CompanyTXTPath:         *companyTXT,
			BaseSHA:                *baseSHA,
			MaxActions:             *maxActions,
			SetMaxActions:          setMaxActions,
			AsOf:                   *asOf,
			DryRun:                 *dryRun,
			OutPath:                *out,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return exitIOError
		}
		return exitOK

	case "admission-pr":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: geoip-ctl maint admission-pr <preflight|reconcile|reconcile-maintenance|publish|publish-maintenance> [flags]")
			return exitIOError
		}
		op := rest[0]
		fs := flag.NewFlagSet("maint admission-pr", flag.ContinueOnError)
		fs.SetOutput(stderr)
		repo := fs.String("repo", "", "GitHub repository owner/name")
		repoDir := fs.String("repo-dir", ".", "local git repository checkout directory")
		dataDir := fs.String("data-dir", ".github/data", "data directory containing registries")
		companyTXT := fs.String("company-txt", "geoip_RU_company_asns.txt", "root company ASNs mirror path")
		state := fs.String("state", "", "managed state JSON path")
		findingsState := fs.String("findings-state", "", "optional managed findings state JSON path for auto-closure on reconcile-maintenance")
		plan := fs.String("plan", "", "admission or maintenance plan JSON path")
		branch := fs.String("branch", "", "managed branch name override")
		prsJSON := fs.String("prs-json", "", "optional local PR snapshot JSON for reconciliation")
		mainSHA := fs.String("main-sha", "", "current main branch SHA")
		manifestJSON := fs.String("manifest-json", "", "optional published release manifest JSON")
		releaseDir := fs.String("release-dir", "", "optional verified release directory containing geoip_RU.dat and manifests")
		releaseConfirmed := fs.Bool("release-confirmed", false, "whether published release manifest was verified")
		snapshotTag := fs.String("snapshot-tag", "", "latest published release snapshot tag")
		hasValidToken := fs.Bool("has-valid-token", false, "whether AUTO_ADMISSION_TOKEN preflight succeeded")
		tokenError := fs.String("token-error", "", "token preflight error reason")
		dryRun := fs.Bool("dry-run", false, "evaluate without pushing or mutating state")
		out := fs.String("output", "", "output result JSON path")
		fixture := fs.String("dry-run-fixture", "", "isolated PR lifecycle fixture JSON; stdout only")
		if err := fs.Parse(rest[1:]); err != nil {
			return exitIOError
		}
		if *fixture != "" {
			if (op != "reconcile" && op != "reconcile-maintenance") || *repo != "" || *out != "" || *state != "" || *plan != "" {
				fmt.Fprintln(stderr, "ERROR: admission-pr --dry-run-fixture supports reconcile/reconcile-maintenance only and cannot be combined with --repo, --state, --plan or --output flags")
				return exitIOError
			}
			if err := maintpr.RunPRLifecycleFixture(op, *fixture, stdout); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			return exitOK
		}
		switch op {
		case "preflight":
			b, _ := json.MarshalIndent(maint.RunAdmissionPRPreflight(*repo), "", "  ")
			if *out != "" {
				if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
					fmt.Fprintf(stderr, "ERROR: %v\n", err)
					return exitIOError
				}
			} else {
				fmt.Fprintln(stdout, string(b))
			}
		case "reconcile", "reconcile-maintenance":
			if err := maintpr.RunAdmissionPRReconcileWithOptions(maintpr.ManagedPRReconcileOptions{
				Mode:              op,
				Repo:              *repo,
				StatePath:         *state,
				FindingsStatePath: *findingsState,
				PRsJSONPath:       *prsJSON,
				MainSHA:           *mainSHA,
				DataDir:           *dataDir,
				ManifestPath:      *manifestJSON,
				ReleaseDir:        *releaseDir,
				ReleaseConfirmed:  *releaseConfirmed,
				SnapshotTag:       *snapshotTag,
				HasValidToken:     *hasValidToken,
				TokenError:        *tokenError,
				DryRun:            *dryRun,
				OutPath:           *out,
				RepoDir:           *repoDir,
			}); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
		case "publish", "publish-maintenance":
			kind := "admission"
			if op == "publish-maintenance" {
				kind = "maintenance"
			}
			res, err := maintpr.RunManagedPRPublish(maintpr.ManagedPRPublishOptions{
				Kind:           kind,
				Repo:           *repo,
				RepoDir:        *repoDir,
				DataDir:        *dataDir,
				CompanyTXTPath: *companyTXT,
				StatePath:      *state,
				PlanPath:       *plan,
				Branch:         *branch,
				OutPath:        *out,
				DryRun:         *dryRun,
			})
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return exitIOError
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(stdout, string(b))
			switch res.Status {
			case "PR_CREATED", "BLOCKED_AUTHORIZATION", "LOCKED", "NO_CHANGES", "COOLDOWN_ACTIVE", "DRY_RUN":
				return exitOK
			default:
				fmt.Fprintf(stderr, "ERROR: managed PR publish ended with status=%s reason=%s\n", res.Status, res.Reason)
				return exitIOError
			}
		default:
			fmt.Fprintf(stderr, "unknown admission-pr op %q\n", op)
			return exitIOError
		}
		return exitOK

	default:
		fmt.Fprintf(stderr, "unknown maint subcommand %q\n", sub)
		return exitIOError
	}
}

func addBudgetSecondsFlag(fs *flag.FlagSet) *int {
	return fs.Int("budget-seconds", 0, "")
}
