package worker

import (
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestSourceHealthThresholds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
		raw    bool
		delta  healthDelta
		want   []string
	}{
		{"at both limits", "antifilter-ip.lst", true, healthDelta{"100", "140", "50", "10", "", 4, 2, false}, nil},
		{"one address over loss limit", "antifilter-ip.lst", true, healthDelta{"100", "89", "0", "11", "", 4, 2, false}, []string{"EXCESSIVE_LOSS"}},
		{"prefix aggregation preserves coverage", "RIR:RU", false, healthDelta{"8", "8", "0", "0", "", 4, 1, false}, nil},
		{"family loss", "RIR:RU", false, healthDelta{"100", "0", "0", "100", "", 4, 0, false}, []string{"RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "EXCESSIVE_LOSS"}},
		{"protected IPv6 loss", "iana-ipv6-special-registry.csv:True", true, healthDelta{"184467440737095516160", "166020696663385964544", "0", "18446744073709551616", "", 1, 1, false}, []string{"PROTECTED_SEGMENT_LOST"}},
		{"pinned broad expansion", "geoip_RU_v38_approved_blocked_baseline.txt", true, healthDelta{"100", "151", "51", "0", "", 1, 2, true}, []string{"EXCESSIVE_EXPANSION", "NEW_OVERBROAD_PREFIX", "PINNED_SEGMENT_CHANGED"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := assessHealthCIDR(healthSourceDelta{Source: tc.source, Family: 6, healthDelta: tc.delta}, tc.raw)
			if !slices.Equal(row.Reasons, tc.want) || row.NeedsReview != (len(tc.want) != 0) {
				t.Fatalf("got reasons %v and needs_review=%t, want %v", row.Reasons, row.NeedsReview, tc.want)
			}
		})
	}
	records := assessHealthRecords(map[string]healthRecordDelta{
		"boundary": {Previous: 10, Current: 14, Added: 5, Removed: 1},
		"empty":    {Previous: 0, Current: 0},
		"loss":     {Previous: 10, Current: 8, Removed: 2},
		"growth":   {Previous: 10, Current: 16, Added: 6},
	})
	for _, row := range records {
		if row.NeedsReview != (row.Source != "boundary") {
			t.Fatalf("wrong record drift decision for %s: %+v", row.Source, row)
		}
	}
}

func TestSourceHealthRIRPoolPolicy(t *testing.T) {
	const name = "delegated-arin-extended-latest:"
	for _, status := range []string{"available", "reserved", "allocated", "assigned", "legacy", "all"} {
		t.Run(status, func(t *testing.T) {
			pool := status == "available" || status == "reserved"
			for _, delta := range []healthDelta{
				{PreviousAddresses: "100", CurrentAddresses: "0", Added: "0", Removed: "100", PreviousRecords: 4},
				{PreviousAddresses: "0", CurrentAddresses: "100", Added: "100", Removed: "0", CurrentRecords: 1, NewBroad: true},
			} {
				row := assessHealthCIDR(healthSourceDelta{Source: name + status, Family: 4, healthDelta: delta}, true)
				want := []string{"RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "EXCESSIVE_LOSS"}
				if delta.NewBroad {
					want = []string{"ADDRESS_FAMILY_CHANGED", "EXCESSIVE_EXPANSION"}
					if !pool {
						want = append(want, "NEW_OVERBROAD_PREFIX")
					}
				}
				if !slices.Equal(row.Reasons, want) || row.NeedsReview == pool {
					t.Fatalf("unexpected RIR verdict: %+v", row)
				}
				data, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(data, &fields); err != nil {
					t.Fatal(err)
				}
				if pool {
					if string(fields["blocking_reasons"]) != "[]" || len(row.Warnings) != len(want) {
						t.Fatalf("missing non-blocking diagnostics: %s", data)
					}
					for i, warning := range row.Warnings {
						if warning.ReasonCode != want[i] {
							t.Fatalf("unexpected warning: %+v", warning)
						}
					}
				} else if fields["blocking_reasons"] != nil || fields["warnings"] != nil {
					t.Fatalf("non-pool diagnostics changed: %s", data)
				}
				var publicationRow healthPublicationRow
				if err := json.Unmarshal(data, &publicationRow); err != nil {
					t.Fatal(err)
				}
				req := healthPublicationRequest{
					Rows: []healthPublicationRow{publicationRow}, IntegrityOK: true,
					Predecessor: strings.Repeat("a", 40), HealthySHA: strings.Repeat("b", 64), ObservedSHA: strings.Repeat("c", 64),
					HealthyTag: "geoip-v41-snapshot-1.1", CandidateTag: "geoip-v41-snapshot-2.1",
				}
				report, err := assessHealthPublication(req)
				if err != nil || report.PublicationAllowed != pool {
					t.Fatalf("unexpected publication verdict: %+v, %v", report, err)
				}
				if pool {
					req.IntegrityOK = false
					report, err = assessHealthPublication(req)
					if err != nil || report.PublicationAllowed {
						t.Fatalf("integrity failure accepted: %+v, %v", report, err)
					}
					req.IntegrityOK = true
					req.Rows = append(req.Rows, healthPublicationRow{Source: name + status, Family: json.RawMessage("4"), Reasons: []string{"PROTECTED_SENTINEL_LOST"}, NeedsReview: true})
					report, err = assessHealthPublication(req)
					if err != nil || report.PublicationAllowed {
						t.Fatalf("protected sentinel loss accepted: %+v, %v", report, err)
					}
				}
			}
		})
	}
}

func TestSourceHealthBroadIPv6RIS(t *testing.T) {
	prefix := netip.MustParsePrefix("2000::/3")
	key := risKey{prefix, 64496}
	weak := risPeerCount{small: 4}
	for _, tc := range []struct {
		name        string
		prior       map[risKey]risPeerCount
		fresh       map[risKey]risPeerCount
		priorCount  int
		freshCount  int
		assignments map[risKey]bool
		guards      map[uint32]bool
		status      string
		blocking    []string
	}{
		{"weak disjoint", nil, map[risKey]risPeerCount{key: weak}, 0, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "WARNING", nil},
		{"guard origin", nil, map[risKey]risPeerCount{key: weak}, 0, 1, map[risKey]bool{}, map[uint32]bool{64496: true}, "FAIL", []string{"NEW_OVERBROAD_RIS_PREFIX"}},
		{"ipverse match", map[risKey]risPeerCount{key: weak}, nil, 1, 0, map[risKey]bool{key: true}, map[uint32]bool{64500: true}, "FAIL", []string{"REMOVED_OVERBROAD_RIS_PREFIX"}},
		{"unbound ipverse", nil, map[risKey]risPeerCount{key: weak}, 0, 1, nil, map[uint32]bool{64500: true}, "FAIL", []string{"NEW_OVERBROAD_RIS_PREFIX"}},
		{"strong observation", nil, map[risKey]risPeerCount{key: {small: 5}}, 0, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "FAIL", []string{"NEW_OVERBROAD_RIS_PREFIX"}},
		{"changed peer count", map[risKey]risPeerCount{key: weak}, map[risKey]risPeerCount{key: {small: 3}}, 1, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "FAIL", []string{"RIS_BROAD_ORIGIN_EVIDENCE_CHANGED"}},
		{"incomplete evidence", nil, nil, 0, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "FAIL", []string{"RIS_BROAD_EVIDENCE_INCOMPLETE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := assessBroadIPv6RIS(healthRISRow{
				SemanticStatus: "CHECKED", Reasons: []string{},
				PreviousRecords: tc.priorCount, CurrentRecords: tc.freshCount,
			}, [2]map[risKey]risPeerCount{tc.prior, tc.fresh}, tc.assignments, tc.guards)
			if row.SemanticStatus != tc.status || row.NeedsReview != (tc.status == "FAIL") ||
				!slices.Equal(row.BlockingReasons, tc.blocking) {
				t.Fatalf("unexpected broad RIS verdict %+v", row)
			}
			if tc.status == "WARNING" && (len(row.Warnings) != 1 || row.Warnings[0] != (healthRISWarning{"NEW_OVERBROAD_RIS_PREFIX", 1})) {
				t.Fatalf("missing policy-inert warning: %+v", row)
			}
		})
	}
}

func TestSourceHealthIntervalDigest(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	delta, _, _, err := compareHealthPrefixes(nil, healthPrefixSet{prefix: {}}, true, 8)
	if err != nil {
		t.Fatal(err)
	}
	if delta.AffectedIntervalsDigest != "6ecd841600bd83c8954e1652b1ddc9374ad89a5212a0d9a5ea8f1a108e606d2c" {
		t.Fatalf("unexpected canonical interval digest %s", delta.AffectedIntervalsDigest)
	}
	split := healthPrefixSet{
		netip.MustParsePrefix("192.0.2.128/25"): {},
		netip.MustParsePrefix("192.0.2.0/25"):   {},
	}
	aggregated := healthPrefixSet{prefix: {}}
	for range 5 {
		partitioned, _, _, err := compareHealthPrefixes(nil, split, true, 8)
		if err != nil || partitioned.AffectedIntervalsDigest != delta.AffectedIntervalsDigest {
			t.Fatalf("equivalent partition changed added digest: %+v, %v", partitioned, err)
		}
		removed, _, _, err := compareHealthPrefixes(aggregated, nil, true, 8)
		if err != nil {
			t.Fatal(err)
		}
		partitioned, _, _, err = compareHealthPrefixes(split, nil, true, 8)
		if err != nil || partitioned.AffectedIntervalsDigest != removed.AffectedIntervalsDigest {
			t.Fatalf("equivalent partition changed removed digest: %+v, %v", partitioned, err)
		}
	}
	if got := intervalDeltaDigest(nil, nil); got != "60b5dfee0e3d6a32c4d58af3826bfee7c18868c22d630cdb4127a7998c049738" {
		t.Fatalf("unexpected empty interval digest %s", got)
	}
}

func TestSemanticHealthReviewDigestIgnoresUnconfirmedCIDRDiagnostics(t *testing.T) {
	base := `{"source":"routing-outcome:RU","family":4,"added":"256","removed":"0","unconfirmed_added":"256","hard_exclusion_overlap":"0","reasons":["UNCONFIRMED_DIRECT_EXPANSION"],"needs_review":true,"affected_intervals_digest":"abc"}`
	withPrefixes := `{"source":"routing-outcome:RU","family":4,"added":"256","removed":"0","unconfirmed_added":"256","hard_exclusion_overlap":"0","reasons":["UNCONFIRMED_DIRECT_EXPANSION"],"needs_review":true,"affected_intervals_digest":"abc","unconfirmed_prefixes":["192.0.2.0/24"],"unconfirmed_prefixes_truncated":true}`
	parse := func(data string) healthPublicationRow {
		t.Helper()
		var row healthPublicationRow
		if err := json.Unmarshal([]byte(data), &row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before, beforeRows, err := semanticHealthReviewDigest(strings.Repeat("a", 40), []healthPublicationRow{parse(base)})
	if err != nil {
		t.Fatal(err)
	}
	after, afterRows, err := semanticHealthReviewDigest(strings.Repeat("a", 40), []healthPublicationRow{parse(withPrefixes)})
	if err != nil {
		t.Fatal(err)
	}
	if before != after || beforeRows != afterRows {
		t.Fatalf("CIDR diagnostics changed semantic review digest: %s/%s -> %s/%s", before, beforeRows, after, afterRows)
	}
}

func TestSourceHealthRegionalASNRanges(t *testing.T) {
	records := map[string]map[healthASNRange]struct{}{
		"rir": {
			{"RU", "allocated", 100, 3}: {},
			{"BY", "assigned", 103, 2}:  {},
			{"KZ", "legacy", 200, 1}:    {},
			{"RU", "reserved", 105, 2}:  {},
			{"RU", "available", 107, 2}: {},
			{"US", "allocated", 300, 1}: {},
		},
	}
	if got := extractRegionalASNRanges(records); !slices.Equal(got, [][2]uint64{{100, 104}, {200, 200}}) {
		t.Fatalf("unexpected regional ASN ranges %v", got)
	}
}

func TestSourceHealthRISAggregationPreservesCoverage(t *testing.T) {
	group := healthDelta{PreviousAddresses: "8", CurrentAddresses: "8", Added: "0", Removed: "0", PreviousRecords: 4, CurrentRecords: 1}
	rows := assessHealthRIS(4, healthRISDelta{PreviousAvailable: true, CurrentAvailable: true, Groups: []healthDelta{group}}, [2]map[risKey]risPeerCount{}, nil, nil)
	if len(rows) != 1 || rows[0].(healthRISRow).NeedsReview {
		t.Fatalf("equivalent coverage incorrectly blocked: %+v", rows)
	}
}

func TestRoutingOutcomePublication(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rows      []healthPublicationRow
		integrity bool
		allowed   bool
		status    string
	}{
		{"justified delta", nil, true, true, "PASS"},
		{"unconfirmed", []healthPublicationRow{{Source: "routing-outcome:RU", NeedsReview: true, Reasons: []string{"UNCONFIRMED_DIRECT_EXPANSION"}}}, true, false, "PASS"},
		{"protected loss", []healthPublicationRow{{Source: "routing-outcome:PRIVATE", NeedsReview: true, Reasons: []string{"PROTECTED_COVERAGE_LOST"}}}, true, false, "FAIL"},
		{"hard exclusion", []healthPublicationRow{{Source: "routing-outcome:RU", NeedsReview: true, Reasons: []string{"MANDATORY_HARD_EXCLUSION_VIOLATED"}}}, true, false, "FAIL"},
		{"unchanged outcome with corrupt source", []healthPublicationRow{{Source: "delegated-ripencc-latest:allocated", NeedsReview: true, Reasons: []string{"RECORD_COUNT_COLLAPSE", "EXCESSIVE_LOSS"}}}, true, false, "FAIL"},
		{"unchanged outcome with failed integrity", nil, false, false, "FAIL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := append([]healthPublicationRow{{Source: "routing-outcome:RU"}, {Source: "routing-outcome:PRIVATE"}}, tc.rows...)
			report, err := assessHealthPublication(healthPublicationRequest{
				Rows: rows, Predecessor: strings.Repeat("a", 40), HealthySHA: strings.Repeat("b", 64),
				ObservedSHA: strings.Repeat("c", 64), HealthyTag: "v41.2", CandidateTag: "v41.3", IntegrityOK: tc.integrity,
			})
			if err != nil || report.PublicationAllowed != tc.allowed || report.Integrity != tc.status {
				t.Fatalf("unexpected report: %+v, %v", report, err)
			}
			if len(tc.rows) != 0 && report.RoutingCritical != "FAIL" {
				t.Fatalf("routing-critical deviation did not block: %+v", report)
			}
		})
	}
}

func TestSemanticReviewedRecovery(t *testing.T) {
	t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
	var rows []healthPublicationRow
	if err := json.Unmarshal([]byte(`[
		{"source":"selected-origin-labels","family":6,"reasons":["ORIGIN_ADMISSION_LOST"],"needs_review":true,"unconfirmed_replaced_records":1,"affected_intervals_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"source":"routing-outcome:RU","family":4,"reasons":["UNCONFIRMED_DIRECT_EXPANSION"],"needs_review":true,"added":"256","removed":"0","unconfirmed_added":"256","affected_intervals_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{"source":"antifilter-ip.lst","family":4,"reasons":["EXCESSIVE_LOSS"],"needs_review":true,"previous_addresses":"100","removed":"20"}
	]`), &rows); err != nil {
		t.Fatal(err)
	}
	req := healthPublicationRequest{
		Rows: rows, Predecessor: strings.Repeat("a", 40), HealthySHA: strings.Repeat("b", 64),
		ObservedSHA: strings.Repeat("c", 64), HealthyTag: "v41.2", CandidateTag: "v41.3", IntegrityOK: true,
		ProvenanceSHA: strings.Repeat("d", 64), CandidateSHA: strings.Repeat("e", 64),
	}
	blocked, err := assessHealthPublication(req)
	if err != nil || blocked.PublicationAllowed || blocked.Integrity != "PASS" || blocked.RoutingCritical != "FAIL" || !healthSHA256.MatchString(blocked.ReviewDigest) {
		t.Fatalf("unexpected blocked report: %+v, %v", blocked, err)
	}
	// Cross-language vector from the archived Python canonical_deviation contract.
	if blocked.ReviewDigest != "5b95b0f50feadb1f5776da2d4fd90f8734d3981a2c2191a059cca5297f690eac" {
		t.Fatalf("digest differs from Python: %s", blocked.ReviewDigest)
	}
	req.ReviewedDigest = blocked.ReviewDigest
	req.ProvenanceSHA, req.CandidateSHA = strings.Repeat("8", 64), strings.Repeat("9", 64)
	slices.Reverse(req.Rows)
	recovered, err := assessHealthPublication(req)
	rec := recovered.ReviewedRecovery
	if err != nil || !recovered.PublicationAllowed || recovered.RoutingCritical != "REVIEWED_RECOVERY" ||
		recovered.Advisory != "DEGRADED" || rec == nil || rec.BlockingCount != 2 ||
		rec.ProvenanceSHA != req.ProvenanceSHA || rec.CandidateSHA != req.CandidateSHA || rec.Predecessor != req.Predecessor ||
		rec.RowsDigest != "cf99192daf9a25d9e5d48a62cac08309e0f536408397b6ca3681ab03127682e1" ||
		!slices.Equal(rec.BlockingSources, []string{"routing-outcome:RU", "selected-origin-labels"}) {
		t.Fatalf("unexpected recovery: %+v, %v", recovered, err)
	}
	for _, row := range req.Rows {
		if !row.NeedsReview {
			t.Fatal("recovery mutated diagnostic rows")
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*healthPublicationRequest)
	}{
		{"wrong digest", func(r *healthPublicationRequest) { r.ReviewedDigest = strings.Repeat("f", 64) }},
		{"predecessor", func(r *healthPublicationRequest) { r.Predecessor = strings.Repeat("b", 40) }},
		{"integrity", func(r *healthPublicationRequest) { r.IntegrityOK = false }},
		{"missing binding", func(r *healthPublicationRequest) { r.CandidateSHA = "" }},
		{"additional deviation", func(r *healthPublicationRequest) { r.Rows = append(r.Rows, r.Rows[1]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := req
			tc.change(&changed)
			got, err := assessHealthPublication(changed)
			if err != nil || got.PublicationAllowed || got.ReviewedRecovery != nil {
				t.Fatalf("unexpected recovery: %+v, %v", got, err)
			}
		})
	}
	// Same counts, different affected intervals must require a different review.
	changed := req
	changed.Rows = slices.Clone(req.Rows)
	changed.Rows[1].fields = maps.Clone(changed.Rows[1].fields)
	changed.Rows[1].fields["affected_intervals_digest"] = json.RawMessage(`"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"`)
	got, err := assessHealthPublication(changed)
	if err != nil || got.PublicationAllowed || got.ReviewDigest == req.ReviewedDigest {
		t.Fatalf("changed interval deviation accepted: %+v, %v", got, err)
	}
	for _, reason := range []string{"RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "NEW_OVERBROAD_PREFIX",
		"PROTECTED_SEGMENT_LOST", "PROTECTED_SENTINEL_LOST", "PINNED_SEGMENT_CHANGED",
		"PROTECTED_SEGMENT_CHANGED", "MANDATORY_HARD_EXCLUSION_VIOLATED", "PROTECTED_COVERAGE_LOST"} {
		row := healthPublicationRow{Source: "Telegram", Family: json.RawMessage("4"), NeedsReview: true, Reasons: []string{reason}}
		forged := req
		forged.Rows = []healthPublicationRow{row}
		forged.ReviewedDigest, _, err = semanticHealthReviewDigest(forged.Predecessor, forged.Rows)
		if err != nil {
			t.Fatal(err)
		}
		got, err := assessHealthPublication(forged)
		if err != nil || got.PublicationAllowed || got.ReviewedRecovery != nil || got.ReviewDigest != "" {
			t.Fatalf("%s: unexpected recovery %+v, %v", reason, got, err)
		}
	}
	for _, row := range []healthPublicationRow{
		{Source: "Telegram", Family: json.RawMessage("4"), NeedsReview: true},
		{Source: healthHostSource, Family: json.RawMessage("4"), NeedsReview: true, Reasons: []string{"EXCESSIVE_EXPANSION"}},
	} {
		bad := req
		bad.Rows = append(slices.Clone(req.Rows), row)
		got, err := assessHealthPublication(bad)
		if err != nil || got.PublicationAllowed || got.ReviewDigest != "" {
			t.Fatalf("non-reviewable deviation accepted: %+v, %v", got, err)
		}
	}
	clean := req
	clean.Rows = []healthPublicationRow{{Source: "Telegram"}}
	if _, err := assessHealthPublication(clean); err == nil {
		t.Fatal("stale confirmation accepted")
	}
	bad := req
	bad.ReviewedDigest = "bad"
	if _, err := assessHealthPublication(bad); err == nil {
		t.Fatal("malformed confirmation accepted")
	}
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	if _, err := assessHealthPublication(req); err == nil {
		t.Fatal("reviewed recovery accepted on pull_request")
	}
}

func TestReviewedRecoveryPredecessor(t *testing.T) {
	t.Setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
	var row healthPublicationRow
	if err := json.Unmarshal([]byte(`{"source":"selected-origin-labels","family":4,"reasons":["ORIGIN_ADMISSION_LOST"],"needs_review":true,"unconfirmed_replaced_records":1}`), &row); err != nil {
		t.Fatal(err)
	}
	req := healthPublicationRequest{
		Rows: []healthPublicationRow{row}, Predecessor: strings.Repeat("a", 40),
		HealthySHA: strings.Repeat("b", 64), ObservedSHA: strings.Repeat("b", 64),
		HealthyTag: "v41.2", CandidateTag: "v41.3", IntegrityOK: true,
		ProvenanceSHA: strings.Repeat("c", 64), CandidateSHA: strings.Repeat("d", 64),
	}
	var err error
	req.ReviewedDigest, _, err = semanticHealthReviewDigest(req.Predecessor, req.Rows)
	if err != nil {
		t.Fatal(err)
	}
	report, err := assessHealthPublication(req)
	if err != nil || report.ReviewedRecovery == nil {
		t.Fatalf("missing recovery: %+v, %v", report, err)
	}
	spec := healthBaselineSpec{PreviousObservedSHA: req.ObservedSHA, PreviousTag: req.CandidateTag}
	setPolicy := func(report healthPublicationReport) {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"predecessor_release_sha": req.Predecessor, "input_provenance_sha256": req.ProvenanceSHA,
			"output_sha256": req.CandidateSHA, "source_health": report,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &spec.PreviousPolicy); err != nil {
			t.Fatal(err)
		}
	}
	setPolicy(report)
	if item, degraded, err := previousHealthBaseline(spec); err != nil || degraded || item.HealthyTag != req.CandidateTag {
		t.Fatalf("valid recovery rejected: %+v, %v, %v", item, degraded, err)
	}
	for _, mutate := range []func(*healthReviewedRecovery){
		func(r *healthReviewedRecovery) { r.CandidateSHA = strings.Repeat("0", 64) },
		func(r *healthReviewedRecovery) { r.ProvenanceSHA = strings.Repeat("0", 64) },
		func(r *healthReviewedRecovery) { r.Predecessor = strings.Repeat("0", 40) },
		func(r *healthReviewedRecovery) { r.RowsDigest = strings.Repeat("0", 64) },
		func(r *healthReviewedRecovery) { r.BlockingCount = 0 },
	} {
		bad := report
		rec := *report.ReviewedRecovery
		mutate(&rec)
		bad.ReviewedRecovery = &rec
		setPolicy(bad)
		if _, _, err := previousHealthBaseline(spec); err == nil {
			t.Fatal("tampered recovery accepted")
		}
	}
	report.RoutingCritical = "PASS"
	setPolicy(report)
	if _, _, err := previousHealthBaseline(spec); err == nil {
		t.Fatal("PASS with recovery accepted")
	}
}

func TestCoreBlockHealthPublication(t *testing.T) {
	req := healthPublicationRequest{
		CoreBlocks: true, IntegrityOK: true,
		Predecessor: strings.Repeat("a", 40), CandidateTag: "v41.3",
		Rows: []healthPublicationRow{{Source: "antifilter-subnet.lst", Family: json.RawMessage("4")}},
	}
	check := func(allowed bool, integrity string) {
		t.Helper()
		report, err := assessHealthPublication(req)
		if err != nil || report.PublicationAllowed != allowed || report.Integrity != integrity ||
			report.Advisory != "UNAVAILABLE" || len(report.Baselines) != 0 || len(report.Losses) != 0 {
			t.Fatalf("unexpected Core health report: %+v, %v", report, err)
		}
		if _, ok := report.Policies[healthHostSource]; ok {
			t.Fatal("advisory source included in Core source policies")
		}
	}
	check(true, "PASS")
	req.Rows = append(req.Rows, healthPublicationRow{Source: healthHostSource, NeedsReview: true, Reasons: []string{"RECORD_COUNT_COLLAPSE"}})
	check(true, "PASS")
	req.IntegrityOK = false
	check(false, "FAIL")
	req.IntegrityOK = true
	req.Rows[0].NeedsReview = true
	req.Rows[0].Reasons = []string{"RECORD_COUNT_COLLAPSE"}
	check(false, "FAIL")
	req.Rows[0].NeedsReview = false
	req.CoreBlocks = false
	if _, err := assessHealthPublication(req); err == nil {
		t.Fatal("non-Core decision accepted missing baseline identity")
	}
}

func TestRetiredDiscoverySourcesAreNotRoutingInputs(t *testing.T) {
	for _, name := range []string{"third-party-a.dat", "third-party-b.dat", "unknown-ru.dat", "unknown-by.dat", "third-party-ipv4.txt"} {
		if _, err := healthRoutingRole(name); err == nil {
			t.Errorf("retired source accepted: %s", name)
		}
	}
	for _, name := range []string{"third-party-a.dat:DIRECT", "third-party-a.dat:PRIVATE", "THIRD_PARTY:IPv4", "third-party-b.dat:RU"} {
		if roles := healthSentinelRoles(name); len(roles) != 0 {
			t.Errorf("retired source has sentinel roles: %s", name)
		}
	}
}
