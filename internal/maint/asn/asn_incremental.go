package asn

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type incrementalObservation struct {
	ASN      uint32   `json:"asn"`
	Source   string   `json:"source"`
	Prefixes []string `json:"prefixes"`
}

// IXP discovery shares the managed research checkpoint and the normal ASN
// research queue. It never writes a production registry.
func runIncrementalPeeringDBIXP(ctx context.Context, path string, state map[string]any, known, guards map[uint32]bool, client *http.Client, fetch auditJSONFetcher, now time.Time) (map[string]any, error) {
	report := discoverPeeringDBRussianIXP(ctx, state, known, guards, client, fetch, now, waitPeeringDBIXP)
	if report["status"] == "COLLECTED" || report["status"] == "PARTIAL" {
		if err := saveResearchProgress(path, state, now); err != nil {
			return nil, err
		}
	}
	return report, nil
}

// prioritizeImportedNetNew uses only fresh, release-bound exact measurements.
// Unknown measurements remain eligible for research.
func prioritizeImportedNetNew(queue []uint32, entries map[string]any, masks researchCoverageMasks, now time.Time) ([]uint32, []uint32) {
	positive, unknown, zero := []uint32{}, []uint32{}, []uint32{}
	for _, asn := range queue {
		entry, _ := entries[fmt.Sprint(asn)].(map[string]any)
		coverage, _ := entry["coverage"].(map[string]any)
		if masks.DatSHA == "" || masks.MaskSHA == "" || coverage["coverage_status"] != "EXACT" ||
			coverage["dat_sha256"] != masks.DatSHA || coverage["masks_sha256"] != masks.MaskSHA || !researchEvidenceFresh(entry, now) {
			unknown = append(unknown, asn)
			continue
		}
		v4, ok4 := new(big.Int).SetString(fmt.Sprint(coverage["uncovered_v4_ips"]), 10)
		v6, ok6 := new(big.Int).SetString(fmt.Sprint(coverage["uncovered_v6_ips"]), 10)
		if !ok4 || !ok6 || v4.Sign() < 0 || v6.Sign() < 0 {
			unknown = append(unknown, asn)
		} else if v4.Sign() == 0 && v6.Sign() == 0 {
			zero = append(zero, asn)
		} else {
			positive = append(positive, asn)
		}
	}
	return append(positive, unknown...), zero
}

func readIncrementalRIRSeeds(paths []string) (map[uint32]map[string]bool, error) {
	seeds := map[uint32]map[string]bool{}
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		err = scanIncrementalRIR(f, seeds)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	return seeds, nil
}

func scanIncrementalRIR(r io.Reader, seeds map[uint32]map[string]bool) error {
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 7 || f[2] != "asn" || (f[1] != "RU" && f[1] != "BY" && f[1] != "KZ") || (f[6] != "allocated" && f[6] != "assigned" && f[6] != "legacy") {
			continue
		}
		first, e1 := strconv.ParseUint(f[3], 10, 32)
		count, e2 := strconv.ParseUint(f[4], 10, 32)
		if e1 != nil || e2 != nil || first == 0 || count == 0 || count > 100000 || first+count-1 > 4294967295 {
			return fmt.Errorf("invalid delegated ASN range")
		}
		for n := first; n < first+count; n++ {
			asn := uint32(n)
			if seeds[asn] == nil {
				seeds[asn] = map[string]bool{}
			}
			seeds[asn]["rir-delegated:"+f[0]+":"+f[1]] = true
			if len(seeds) > 100000 {
				return fmt.Errorf("incremental RIR ASN seed limit exceeded")
			}
		}
	}
	return s.Err()
}

func fetchIncrementalObservations(ctx context.Context, seeds map[uint32]map[string]bool, offset, limit int, fetch auditJSONFetcher) ([]incrementalObservation, *int, []string) {
	asns := make([]uint32, 0, len(seeds))
	for asn := range seeds {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	rows, errors := []incrementalObservation{}, []string{}
	next := min(offset, len(asns))
	for _, asn := range asns[next:min(next+limit, len(asns))] {
		if ctx.Err() != nil {
			errors = append(errors, "audit budget expired")
			break
		}
		doc, err := fetch(fmt.Sprintf("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d", asn))
		data, _ := doc["data"].(map[string]any)
		prefixRows, ok := data["prefixes"].([]any)
		prefixes := map[string]bool{}
		if err == nil && ok && doc["status"] == "ok" {
			for _, raw := range prefixRows {
				item, _ := raw.(map[string]any)
				value, _ := item["prefix"].(string)
				p, e := bgpindex.ParseStrictPrefix(value)
				if e != nil || p.Bits() == 0 {
					err = fmt.Errorf("invalid announced prefix")
					break
				}
				prefixes[p.String()] = true
			}
		} else if err == nil {
			err = fmt.Errorf("invalid announced-prefixes response")
		}
		if ctx.Err() != nil {
			errors = append(errors, "audit budget expired")
			break
		}
		for _, source := range sortedKeys(seeds[asn]) {
			rows = append(rows, incrementalObservation{asn, source, []string{}})
		}
		source := "ripestat:announced-prefixes"
		if err != nil {
			errors = append(errors, fmt.Sprintf("AS%d: %v", asn, err))
			source += "-unavailable"
			prefixes = nil
		}
		rows = append(rows, incrementalObservation{asn, source, sortedKeys(prefixes)})
		next++
	}
	if next < len(asns) {
		return rows, &next, errors
	}
	return rows, nil, errors
}

func measureShadowValue(candidate ipset.Space, ru, private, hard *ipset.Space) map[string]any {
	status := "UNKNOWN"
	var covered, newSpace, useful ipset.Space
	complete := ru != nil && private != nil && hard != nil
	if ru != nil && !candidate.IsEmpty() {
		covered = candidate.Intersect(*ru)
		newSpace = candidate.Subtract(*ru)
		switch {
		case covered.Equal(candidate):
			status = "FULL"
		case covered.IsEmpty():
			status = "NONE"
		default:
			status = "PARTIAL"
		}
		if complete {
			useful = newSpace.Subtract(private.Union(*hard))
		}
	}
	out := map[string]any{"coverage_status": status, "hard_exclusions_available": hard != nil, "private_available": private != nil, "mode": "advisory/shadow", "automatic_admission": false, "manual_review_required": true}
	for _, family := range []int{4, 6} {
		count := func(s ipset.Space) string {
			if family == 4 {
				return s.V4.Count()
			}
			return s.V6.Count()
		}
		set := func(name string, value *ipset.Space) {
			key := fmt.Sprintf("%s_v%d_ips", name, family)
			out[key] = nil
			if value != nil {
				if family == 4 {
					out[key] = json.Number(count(*value))
				} else {
					out[key] = count(*value)
				}
			}
		}
		set("candidate", &candidate)
		if status != "UNKNOWN" {
			set("covered", &covered)
			set("net_new", &newSpace)
		} else {
			set("covered", nil)
			set("net_new", nil)
		}
		if status != "UNKNOWN" && count(newSpace) == "0" {
			zero := ipset.Space{}
			set("useful_net_new", &zero)
		} else if complete && !candidate.IsEmpty() {
			set("useful_net_new", &useful)
		} else {
			set("useful_net_new", nil)
		}
		for name, mask := range map[string]*ipset.Space{"private_overlap": private, "hard_exclusion_overlap": hard} {
			if mask != nil && !candidate.IsEmpty() {
				overlap := candidate.Intersect(*mask)
				set(name, &overlap)
			} else {
				set(name, nil)
			}
		}
	}
	eligible := (status == "PARTIAL" || status == "NONE") && complete && !useful.IsEmpty()
	reason := "zero_useful_net_new"
	switch {
	case eligible:
		reason = "positive_value_manual_review_only"
	case status == "UNKNOWN":
		reason = "unknown_coverage"
	case status == "FULL":
		reason = "fully_covered"
	case !complete:
		reason = "missing_exclusion_data"
	}
	out["expansion_pr_eligible"], out["expansion_gate_reason"] = eligible, reason
	out["ipv6_only_gain"] = eligible && useful.V4.IsEmpty() && !useful.V6.IsEmpty()
	return out
}

func discoverIncrementalPrefixes(rows []incrementalObservation, known, guards map[uint32]bool, ru, private, hard *ipset.Space) (map[string]any, error) {
	grouped := map[uint32]map[string]map[string]bool{}
	asnSources := map[uint32]map[string]bool{}
	for _, row := range rows {
		if row.ASN == 0 || strings.TrimSpace(row.Source) == "" || row.Prefixes == nil {
			return nil, fmt.Errorf("invalid incremental observation")
		}
		if grouped[row.ASN] == nil {
			grouped[row.ASN] = map[string]map[string]bool{}
			asnSources[row.ASN] = map[string]bool{}
		}
		asnSources[row.ASN][row.Source] = true
		for _, raw := range row.Prefixes {
			p, err := bgpindex.ParseStrictPrefix(raw)
			if err != nil || p.Bits() == 0 {
				return nil, fmt.Errorf("invalid incremental candidate prefix")
			}
			key := p.String()
			if grouped[row.ASN][key] == nil {
				grouped[row.ASN][key] = map[string]bool{}
			}
			grouped[row.ASN][key][row.Source] = true
		}
	}
	asns := make([]uint32, 0, len(grouped))
	for asn := range grouped {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	candidates, summaries, queue := []map[string]any{}, []map[string]any{}, []map[string]any{}
	for _, asn := range asns {
		prefixes := make([]string, 0, len(grouped[asn]))
		for p := range grouped[asn] {
			prefixes = append(prefixes, p)
		}
		sort.Strings(prefixes)
		var all []netip.Prefix
		for _, prefix := range prefixes {
			p, _ := bgpindex.ParseStrictPrefix(prefix)
			all = append(all, p)
			space, err := ipset.FromPrefixes([]netip.Prefix{p})
			if err != nil {
				return nil, err
			}
			row := measureShadowValue(space, ru, private, hard)
			kind := "INDEPENDENT_ASN_PREFIX"
			if known[asn] || guards[asn] {
				kind = "KNOWN_ASN_PREFIX"
			}
			row["asn"], row["prefix"], row["known_asn"], row["candidate_kind"], row["sources"] = asn, prefix, known[asn] || guards[asn], kind, sortedKeys(grouped[asn][prefix])
			if guards[asn] {
				row["expansion_pr_eligible"], row["expansion_gate_reason"] = false, "global_guard"
			}
			candidates = append(candidates, row)
			if row["expansion_pr_eligible"] == true {
				queue = append(queue, row)
			}
		}
		space, err := ipset.FromPrefixes(all)
		if err != nil {
			return nil, err
		}
		summary := measureShadowValue(space, ru, private, hard)
		summary["asn"], summary["known_asn"], summary["sources"], summary["prefix_count"] = asn, known[asn] || guards[asn], sortedKeys(asnSources[asn]), len(prefixes)
		if guards[asn] {
			summary["expansion_pr_eligible"], summary["expansion_gate_reason"] = false, "global_guard"
		}
		summaries = append(summaries, summary)
	}
	return map[string]any{"schema": "v42-incremental-prefix-discovery-v1", "mode": "advisory/shadow", "automatic_admission": false, "production_registry_mutation": false, "asn_summaries": summaries, "candidates": candidates, "expansion_review_queue": queue, "note": "Manual research only; overlapping candidate gains are not additive."}, nil
}

// readKnownOperatorSeeds adds exact reviewed origins to the corporate seed set.
func readKnownOperatorSeeds(path string, seeds map[uint32]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	if !s.Scan() {
		return fmt.Errorf("missing operator registry header")
	}
	header := strings.TrimSuffix(s.Text(), "\r")
	if header != "country\tprefix\torigin_asn" && header != "country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url" {
		return fmt.Errorf("invalid operator registry header")
	}
	for s.Scan() {
		fields := strings.Split(strings.TrimSpace(s.Text()), "\t")
		if len(fields) == 1 && fields[0] == "" {
			continue
		}
		if len(fields) != len(strings.Split(header, "\t")) {
			return fmt.Errorf("invalid operator registry row")
		}
		p, err := bgpindex.ParseStrictPrefix(fields[1])
		if err != nil || p.Bits() == 0 {
			return fmt.Errorf("invalid operator prefix")
		}
		asn, err := bgpindex.ParseASNToken(fields[2])
		if err != nil || asn == 0 {
			return fmt.Errorf("invalid operator ASN")
		}
		seeds[asn] = true
	}
	return s.Err()
}

// RunKnownIncrementalShadow compares supplied routing snapshots with the DAT.
// It never writes research state or production registries.
func RunKnownIncrementalShadow(dataDir, datPath, risDir, ipversePath, importedState string, now time.Time, stdout io.Writer) error {
	if datPath == "" || risDir == "" || ipversePath == "" {
		return fmt.Errorf("known discovery requires DAT, RIS directory and ipverse archive")
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}
	known := map[uint32]bool{}
	for _, target := range targets {
		if target.layer == "CORPORATE" || target.layer == "VERIFIED_SERVICE_OVERLAY" {
			known[target.asn] = true
		}
	}
	if err := readKnownOperatorSeeds(filepath.Join(dataDir, "v41-reviewed-operator-prefixes.tsv"), known); err != nil {
		return err
	}
	imported := map[uint32]time.Time{}
	if importedState != "" {
		raw, err := os.ReadFile(importedState)
		if err != nil {
			return err
		}
		state, err := DecodeStateJSONStrict(raw)
		if err != nil {
			return err
		}
		entries, ok := state["candidates"].(map[string]any)
		if state["schema"] != researchStateSchema || !ok {
			return fmt.Errorf("invalid imported research state")
		}
		for key, raw := range entries {
			entry, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid imported candidate")
			}
			if len(researchStrings(entry["external_candidate_imports"])) == 0 {
				continue
			}
			n, err := strconv.ParseUint(key, 10, 32)
			if err != nil || n == 0 {
				return fmt.Errorf("invalid imported ASN")
			}
			due := researchTime(entry["next_recheck_at"])
			if due.IsZero() {
				due = now
			}
			imported[uint32(n)] = due
		}
	}
	wanted := map[uint32]bool{}
	for asn := range known {
		wanted[asn] = true
	}
	for asn, due := range imported {
		if !due.After(now) {
			wanted[asn] = true
		}
	}
	cats, sha, err := gate.ReadStrictDAT(datPath)
	if err != nil {
		return err
	}
	ru, ok := cats["RU"]
	if !ok {
		return fmt.Errorf("DAT has no RU category")
	}
	const effectiveName = "geoip_RU_v41_blocked_ip_exclusions.txt"
	releaseDir := filepath.Dir(datPath)
	effective, err := discoveryinput.ReadDiscoveryBlockFeed(releaseDir, dataDir, filepath.Join(releaseDir, effectiveName))
	if err != nil {
		return err
	}
	masks := loadResearchCoverageFrom(releaseDir, dataDir, &effective)
	if masks.Private == nil || masks.Effective == nil || masks.Mandatory == nil || masks.Admission == nil {
		return fmt.Errorf("verified research masks unavailable: %v", masks.Errors)
	}
	excluded := ru.Union(*masks.Private).Union(*masks.Effective).Union(*masks.Mandatory).Union(*masks.Admission)
	f, err := os.Open(ipversePath)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, hashErr := io.Copy(hash, f)
	closeErr := f.Close()
	if hashErr != nil {
		return hashErr
	}
	if closeErr != nil {
		return closeErr
	}
	ipverseSHA := fmt.Sprintf("%x", hash.Sum(nil))
	ipverse, err := replay.ReadIPverseOrigins(ipversePath, wanted)
	if err != nil {
		return err
	}
	rows := []incrementalObservation{}
	add := func(asn uint32, source string, prefixes []string) {
		rows = append(rows, incrementalObservation{asn, source, prefixes})
	}
	for asn, families := range ipverse {
		prefixes := []string{}
		for _, family := range []int{4, 6} {
			for _, p := range families[family] {
				prefixes = append(prefixes, p.String())
			}
		}
		add(asn, "ipverse", prefixes)
	}
	risIdentity := map[string]any{}
	for _, family := range []int{4, 6} {
		seen := map[uint32][]string{}
		stats, err := bgpindex.ReadRISStream(filepath.Join(risDir, fmt.Sprintf("riswhoisdump.IPv%d.gz", family)), family, bgpindex.RISMinPeers, func(p netip.Prefix, asn uint32, peers string) {
			n, e := strconv.ParseInt(peers, 10, 64)
			if wanted[asn] && e == nil && n >= 5 && p.Bits() > 0 {
				seen[asn] = append(seen[asn], p.String())
			}
		})
		if err != nil {
			return err
		}
		risIdentity[fmt.Sprint(family)] = stats
		for asn, prefixes := range seen {
			add(asn, "ris", prefixes)
		}
	}
	grouped := map[uint32][]netip.Prefix{}
	sources := map[uint32]map[string]bool{}
	for _, row := range rows {
		if sources[row.ASN] == nil {
			sources[row.ASN] = map[string]bool{}
		}
		sources[row.ASN][row.Source] = true
		for _, raw := range row.Prefixes {
			p, err := bgpindex.ParseStrictPrefix(raw)
			if err != nil || p.Bits() == 0 {
				return fmt.Errorf("invalid routing prefix")
			}
			grouped[row.ASN] = append(grouped[row.ASN], p)
		}
	}
	summaries, queue, zero, unknown, deferred := []map[string]any{}, []map[string]any{}, []uint32{}, []uint32{}, []uint32{}
	familyQueues := map[string][]uint32{"4": {}, "6": {}}
	asns := map[uint32]bool{}
	for asn := range known {
		asns[asn] = true
	}
	for asn, due := range imported {
		if due.After(now) {
			deferred = append(deferred, asn)
		} else {
			asns[asn] = true
		}
	}
	ordered := make([]uint32, 0, len(asns))
	for asn := range asns {
		ordered = append(ordered, asn)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, asn := range ordered {
		candidate, err := ipset.FromPrefixes(grouped[asn])
		if err != nil {
			return err
		}
		row := map[string]any{"asn": asn, "known_asn": known[asn], "imported": !imported[asn].IsZero(), "global_guard": guards[asn], "sources": sortedKeys(sources[asn]), "automatic_admission": false}
		if len(grouped[asn]) == 0 {
			row["status"] = "UNKNOWN_NO_ROUTES"
			unknown = append(unknown, asn)
		} else {
			missing := candidate.Subtract(excluded)
			row["net_new_v4_ips"], row["net_new_v6_ips"] = json.Number(missing.V4.Count()), missing.V6.Count()
			row["net_new_cidrs"] = missing.ToCIDRs()
			if guards[asn] {
				row["status"] = "GLOBAL_GUARD"
				summaries = append(summaries, row)
				continue
			}
			for _, family := range []struct {
				name  string
				empty bool
			}{{"4", missing.V4.Count() == "0"}, {"6", missing.V6.Count() == "0"}} {
				if !family.empty {
					familyQueues[family.name] = append(familyQueues[family.name], asn)
				}
			}
			if missing.IsEmpty() {
				row["status"] = "ZERO_GAIN"
				zero = append(zero, asn)
			} else {
				row["status"] = "REVIEW_NET_NEW"
				queue = append(queue, row)
			}
		}
		summaries = append(summaries, row)
	}
	sort.Slice(deferred, func(i, j int) bool { return deferred[i] < deferred[j] })
	report := map[string]any{"mode": "advisory/shadow", "automatic_admission": false, "production_registry_mutation": false, "dat_sha256": sha, "ipverse_sha256": ipverseSHA, "ris": risIdentity, "known_seed_count": len(known), "imported_count": len(imported), "asn_summaries": summaries, "review_queue": queue, "zero_gain": zero, "unknown": unknown, "not_due": deferred, "note": "Union of supplied RIS and ipverse observations; source disagreement and locality require manual review. Gains are not additive."}
	report["review_queue_by_family"] = familyQueues
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// RunIncrementalShadow is stdout-only and never reads or updates research state.
func RunIncrementalShadow(dataDir, seedPath string, rirPaths []string, datPath, hardPath string, offset, limit, budgetSeconds int, stdout io.Writer) error {
	if (seedPath != "") == (len(rirPaths) != 0) || offset < 0 || limit <= 0 || limit > 100000 || budgetSeconds <= 0 || budgetSeconds > 1500 {
		return fmt.Errorf("invalid incremental seed source or budget")
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return err
	}
	known := map[uint32]bool{}
	for _, target := range targets {
		known[target.asn] = true
	}
	var ru, private, hard *ipset.Space
	var digest any
	errors := []string{}
	if cats, sha, err := gate.ReadStrictDAT(datPath); err == nil {
		if r, ok := cats["RU"]; ok {
			ru = &r
		}
		if p, ok := cats["PRIVATE"]; ok {
			private = &p
		}
		digest = sha
	} else {
		errors = append(errors, "DAT unavailable: "+err.Error())
	}
	if space, err := discoveryinput.ReadDiscoveryBlockFeed(filepath.Dir(datPath), dataDir, hardPath); err == nil {
		hard = &space
	}
	if hard == nil {
		errors = append(errors, "Complete hard-exclusion CIDR file unavailable")
	}
	var observations []incrementalObservation
	var next *int
	if seedPath != "" {
		f, err := os.Open(seedPath)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
		_ = f.Close()
		if err != nil || len(raw) > 8<<20 || json.Unmarshal(raw, &observations) != nil || observations == nil {
			return fmt.Errorf("invalid or oversized incremental observation list")
		}
	} else {
		seeds, err := readIncrementalRIRSeeds(rirPaths)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budgetSeconds)*time.Second)
		defer cancel()
		client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var sourceErrors []string
		observations, next, sourceErrors = fetchIncrementalObservations(ctx, seeds, offset, limit, auditFetcher(ctx, client))
		errors = append(errors, sourceErrors...)
	}
	report, err := discoverIncrementalPrefixes(observations, known, guards, ru, private, hard)
	if err != nil {
		return err
	}
	report["dat_sha256"], report["next_offset"], report["errors"] = digest, next, errors
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

type ResearchCoverageMasks struct {
	RU, Private, Effective, Mandatory, Admission *ipset.Space
	DatSHA                                       string
	MaskSHA                                      string
	Errors                                       []string
}

type researchCoverageMasks = ResearchCoverageMasks

func loadResearchCoverageFrom(releaseDir, dataDir string, effective *ipset.Space) researchCoverageMasks {
	if dataDir == "" {
		dataDir = ".github/data"
	}
	masks := researchCoverageMasks{Errors: []string{}}
	if releaseDir == "" {
		masks.Errors = append(masks.Errors, "release inputs unavailable")
		return masks
	}
	cats, manifest, err := loadAuditDATSpaces(releaseDir)
	if err != nil {
		masks.Errors = append(masks.Errors, err.Error())
		return masks
	}
	ru, private := cats["RU"], cats["PRIVATE"]
	masks.RU, masks.Private = &ru, &private
	masks.DatSHA = manifest.Assets["geoip_RU.dat"].SHA256
	effectiveSHA := ""
	if effective != nil {
		var err error
		effectiveSHA, err = discoveryinput.DiscoveryBlockDigest(filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"), *effective)
		if err == nil {
			masks.Effective = effective
		}
	}
	if masks.Effective == nil {
		masks.Errors = append(masks.Errors, "effective exclusions unavailable or checksum mismatch")
	}
	const manifestName = "geoip_RU_v41_manifest.json"
	manifestPath := filepath.Join(releaseDir, manifestName)
	want := manifest.Assets[manifestName]
	asset, err := replay.DescribeAsset(manifestPath, want.Bytes)
	if err != nil || asset != want {
		masks.Errors = append(masks.Errors, "release data manifest size or SHA-256 mismatch")
		return masks
	}
	mandatory, admission, err := discoveryinput.ReadDiscoveryMasks(releaseDir, dataDir, masks.DatSHA)
	if err != nil {
		masks.Errors = append(masks.Errors, err.Error())
		return masks
	}
	masks.Mandatory, masks.Admission = &mandatory, &admission
	if effectiveSHA != "" {
		masks.MaskSHA = fmt.Sprintf("%x", sha256.Sum256([]byte(asset.SHA256+":"+effectiveSHA)))
	}
	return masks
}

// Counts use the union of announced intervals and subtract the union of all masks.
func computeExactResearchCoverage(v4, v6 []string, masks researchCoverageMasks) (map[string]any, error) {
	seen := map[netip.Prefix]bool{}
	prefixes := []netip.Prefix{}
	counts := map[int]int{4: 0, 6: 0}
	for _, family := range []struct {
		bits int
		rows []string
	}{{4, v4}, {6, v6}} {
		for _, raw := range family.rows {
			p, err := bgpindex.ParseStrictPrefix(raw)
			if err != nil || p.Bits() == 0 || p.Addr().Is4() != (family.bits == 4) {
				return nil, fmt.Errorf("invalid research announcement %q", raw)
			}
			if !seen[p] {
				seen[p] = true
				prefixes = append(prefixes, p)
				counts[family.bits]++
			}
		}
	}
	candidate, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"coverage_status": "PARTIAL_INPUTS", "dat_sha256": masks.DatSHA, "announced_v4_cidrs": counts[4], "announced_v6_cidrs": counts[6], "fully_covered_prefixes": nil, "partially_covered_prefixes": nil, "uncovered_prefixes": nil, "zero_gain_protected_shift": nil, "net_uncovered_after_exclusions_zero": nil}
	if masks.RU != nil {
		full, partial, uncovered := 0, 0, 0
		for _, p := range prefixes {
			one, err := ipset.FromPrefixes([]netip.Prefix{p})
			if err != nil {
				return nil, err
			}
			overlap := one.Intersect(*masks.RU)
			switch {
			case overlap.Equal(one):
				full++
			case overlap.IsEmpty():
				uncovered++
			default:
				partial++
			}
		}
		out["fully_covered_prefixes"], out["partially_covered_prefixes"], out["uncovered_prefixes"] = full, partial, uncovered
		missing := candidate.Subtract(*masks.RU)
		out["uncovered_cidrs"] = missing.ToCIDRs()
		out["zero_gain_protected_shift"] = !candidate.IsEmpty() && candidate.Subtract(*masks.RU).IsEmpty()
	}
	for _, family := range []int{4, 6} {
		put := func(label string, s *ipset.Space) {
			key := fmt.Sprintf("%s_v%d_ips", label, family)
			out[key] = nil
			if s != nil {
				if family == 4 {
					out[key] = json.Number(s.V4.Count())
				} else {
					out[key] = s.V6.Count()
				}
			}
		}
		put("announced", &candidate)
		if masks.RU != nil {
			covered, newSpace := candidate.Intersect(*masks.RU), candidate.Subtract(*masks.RU)
			put("covered", &covered)
			put("uncovered", &newSpace)
		} else {
			put("covered", nil)
			put("uncovered", nil)
		}
		for label, mask := range map[string]*ipset.Space{"private_overlap": masks.Private, "hard_exclusion_overlap": masks.Effective, "mandatory_hard_overlap": masks.Mandatory, "admission_exclusion_overlap": masks.Admission} {
			if mask != nil {
				overlap := candidate.Intersect(*mask)
				put(label, &overlap)
			} else {
				put(label, nil)
			}
		}
		if masks.RU != nil && masks.Private != nil && masks.Effective != nil && masks.Mandatory != nil && masks.Admission != nil {
			useful := candidate.Subtract(masks.RU.Union(*masks.Private).Union(*masks.Effective).Union(*masks.Mandatory).Union(*masks.Admission))
			put("potentially_admissible", &useful)
			put("net_uncovered", &useful)
			out["coverage_status"] = "EXACT"
			out["masks_sha256"] = masks.MaskSHA
			out["potentially_admissible_cidrs"] = useful.ToCIDRs()
			out["net_uncovered_after_exclusions_zero"] = !candidate.IsEmpty() && useful.IsEmpty()
			out["ipv6_only_gain"] = useful.V4.IsEmpty() && !useful.V6.IsEmpty()
		} else {
			put("potentially_admissible", nil)
			put("net_uncovered", nil)
		}
	}
	return out, nil
}
