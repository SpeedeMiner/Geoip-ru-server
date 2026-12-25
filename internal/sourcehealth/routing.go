package sourcehealth

import (
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func readOverlayExclusions(dataDir string) (map[uint32][]netip.Prefix, error) {
	result := make(map[uint32][]netip.Prefix)
	file, err := os.Open(filepath.Join(dataDir, "v42-verified-service-overlay.tsv"))
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := csv.NewReader(file)
	reader.Comma = '\t'
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	asnColumn, excludedColumn := slices.Index(header, "asn"), slices.Index(header, "excluded_prefixes")
	if asnColumn < 0 || excludedColumn < 0 {
		return nil, errors.New("invalid verified overlay registry")
	}
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			return nil, err
		}
		token := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(row[asnColumn])), "AS")
		asn, err := strconv.ParseUint(token, 10, 32)
		if err != nil || asn == 0 {
			return nil, errors.New("invalid verified overlay ASN")
		}
		var excluded []netip.Prefix
		for _, text := range strings.Split(row[excludedColumn], ",") {
			text = strings.TrimSpace(text)
			if text == "" || text == "-" {
				continue
			}
			prefix, err := readStrictPrefix(text)
			if err != nil {
				return nil, err
			}
			excluded = append(excluded, prefix)
		}
		result[uint32(asn)] = excluded
	}
}

func routingOutcome(opts Options, origins originRecords, admission *originAdmission, extra, hard []netip.Prefix, sentinels map[string][]netip.Addr) ([]any, error) {
	for prefix, asns := range origins {
		if admission.admissible(asns) {
			extra = append(extra, prefix)
		}
	}
	basis, err := ipset.FromPrefixes(extra)
	if err != nil {
		return nil, err
	}
	basis = basis.Union(admission.fallback)
	for _, text := range replay.TelegramPrefixes {
		hard = append(hard, netip.MustParsePrefix(text))
	}
	confirmed, err := replay.ReadConfirmedIPRecords(filepath.Join(opts.DataDir, "v41-reviewed-rkn-ip-records.tsv"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for prefix := range confirmed {
		hard = append(hard, prefix)
	}
	exclusions, err := ipset.FromPrefixes(hard)
	if err != nil {
		return nil, err
	}
	var categories [2]map[string]ipset.Space
	for i, path := range []string{opts.PreviousDAT, opts.CandidateDAT} {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		categories[i], err = emit.DecodeDAT(raw)
		if err != nil || categories[i]["RU"].IsEmpty() || categories[i]["PRIVATE"].IsEmpty() {
			return nil, failure("MANDATORY_SOURCE_INVALID", []string{"previous-dat", "candidate-dat"}[i])
		}
	}
	return compareRoutingOutcome(categories[0], categories[1], basis, exclusions, sentinels), nil
}

func affectedIntervalsDigest(added, removed ipset.Space) string {
	digest := sha256.New()
	for i, space := range []ipset.Space{added, removed} {
		fmt.Fprintln(digest, []string{"A", "R"}[i])
		for _, r := range space.V4.Ranges() {
			fmt.Fprintf(digest, "%032x-%032x\n", r.Start, r.End)
		}
		for _, r := range space.V6.Ranges() {
			fmt.Fprintf(digest, "%016x%016x-%016x%016x\n", r.Start.Hi, r.Start.Lo, r.End.Hi, r.End.Lo)
		}
	}
	return fmt.Sprintf("%x", digest.Sum(nil))
}

func compareRoutingOutcome(previous, candidate map[string]ipset.Space, admission, hard ipset.Space, sentinels map[string][]netip.Addr) []any {
	rows := make([]any, 0, 4)
	for _, family := range []int{4, 6} {
		project := func(s ipset.Space) ipset.Space {
			if family == 4 {
				return ipset.Space{V4: s.V4}
			}
			return ipset.Space{V6: s.V6}
		}
		count := func(s ipset.Space) string {
			if family == 4 {
				return s.V4.Count()
			}
			return s.V6.Count()
		}
		contains := func(s ipset.Space, a netip.Addr) bool {
			if family == 4 {
				return a.Is4() && s.V4.ContainsAddr(a)
			}
			return a.Is6() && s.V6.ContainsAddr(a)
		}
		prevRU, candRU := project(previous["RU"]), project(candidate["RU"])
		prevPrivate, candPrivate := project(previous["PRIVATE"]), project(candidate["PRIVATE"])
		addedRU, removedRU := candRU.Diff(prevRU)
		addedPrivate, removedPrivate := candPrivate.Diff(prevPrivate)
		overlap := candRU.Intersect(candPrivate.Union(project(hard)))
		unconfirmed := addedRU.Subtract(project(admission))
		lostDirect, leakedProxy, lostPrivate := 0, 0, 0
		for _, a := range sentinels["DIRECT"] {
			if contains(prevRU, a) && !contains(candRU, a) {
				lostDirect++
			}
		}
		for _, a := range sentinels["PROXY"] {
			if contains(candRU, a) {
				leakedProxy++
			}
		}
		for _, a := range sentinels["PRIVATE"] {
			if a.Is4() == (family == 4) && !contains(candPrivate, a) {
				lostPrivate++
			}
		}
		ruReasons, privateReasons := []string{}, []string{}
		if !overlap.IsEmpty() || leakedProxy != 0 {
			ruReasons = append(ruReasons, "MANDATORY_HARD_EXCLUSION_VIOLATED")
		}
		if lostDirect != 0 {
			ruReasons = append(ruReasons, "PROTECTED_COVERAGE_LOST")
		}
		if !unconfirmed.IsEmpty() {
			ruReasons = append(ruReasons, "UNCONFIRMED_DIRECT_EXPANSION")
		}
		if prevRU.IsEmpty() != candRU.IsEmpty() {
			ruReasons = append(ruReasons, "ADDRESS_FAMILY_CHANGED")
		}
		if !removedPrivate.IsEmpty() || lostPrivate != 0 {
			privateReasons = append(privateReasons, "PROTECTED_COVERAGE_LOST")
		}
		if prevPrivate.IsEmpty() != candPrivate.IsEmpty() {
			privateReasons = append(privateReasons, "ADDRESS_FAMILY_CHANGED")
		}
		ruDigest := affectedIntervalsDigest(addedRU, removedRU)
		if slices.Equal(ruReasons, []string{"UNCONFIRMED_DIRECT_EXPANSION"}) {
			ruDigest = affectedIntervalsDigest(unconfirmed, ipset.Space{})
		} else if !overlap.IsEmpty() {
			ruDigest = affectedIntervalsDigest(overlap, removedRU)
		}
		deltaRow := func(source string, before, after, added, removed ipset.Space, reasons []string, digest string) map[string]any {
			a, _ := new(big.Int).SetString(count(added), 10)
			r, _ := new(big.Int).SetString(count(removed), 10)
			return map[string]any{
				"source": source, "family": family, "previous_addresses": count(before), "current_addresses": count(after),
				"added": count(added), "removed": count(removed), "net": a.Sub(a, r).String(),
				"reasons": reasons, "needs_review": len(reasons) != 0, "affected_intervals_digest": digest,
			}
		}
		ru := deltaRow("routing-outcome:RU", prevRU, candRU, addedRU, removedRU, ruReasons, ruDigest)
		ru["unconfirmed_added"], ru["hard_exclusion_overlap"] = count(unconfirmed), count(overlap)
		if !unconfirmed.IsEmpty() {
			prefixes := project(unconfirmed).ToCIDRs()
			if len(prefixes) > 64 {
				prefixes = prefixes[:64]
				ru["unconfirmed_prefixes_truncated"] = true
			}
			values := make([]string, len(prefixes))
			for i, prefix := range prefixes {
				values[i] = prefix.String()
			}
			ru["unconfirmed_prefixes"] = values
		}
		ru["lost_direct_sentinels"], ru["leaked_proxy_sentinels"] = lostDirect, leakedProxy
		priv := deltaRow("routing-outcome:PRIVATE", prevPrivate, candPrivate, addedPrivate, removedPrivate, privateReasons, affectedIntervalsDigest(addedPrivate, removedPrivate))
		priv["lost_private_sentinels"] = lostPrivate
		rows = append(rows, ru, priv)
	}
	return rows
}

// A large weak IPv6 aggregate can dominate address counts without changing any
// admitted route. Keep the drift visible, but do not block on loss alone when
// the verified predecessor and candidate have identical routing coverage.
func warnUnchangedWeakRISLoss(integrity bool, risRows, outcomeRows []any) {
	if !integrity || len(outcomeRows) != 4 {
		return
	}
	for i, raw := range outcomeRows {
		row, ok := raw.(map[string]any)
		if !ok || row["source"] != []string{"routing-outcome:RU", "routing-outcome:PRIVATE"}[i%2] ||
			row["family"] != 4+2*(i/2) || row["needs_review"] != false ||
			row["added"] != "0" || row["removed"] != "0" {
			return
		}
	}
	for _, raw := range risRows {
		row, ok := raw.(map[string]any)
		if !ok || row["source"] != "RIS:weak" || row["family"] != float64(6) ||
			row["semantic_status"] != "FAIL" || row["needs_review"] != true {
			continue
		}
		reasons, ok := row["reasons"].([]any)
		if !ok || len(reasons) != 1 || reasons[0] != "EXCESSIVE_LOSS" {
			continue
		}
		row["semantic_status"], row["needs_review"] = "WARNING", false
		row["warnings"] = []any{map[string]any{
			"reason_code": "EXCESSIVE_LOSS", "basis": "UNCHANGED_ROUTING_OUTCOME",
		}}
	}
}
