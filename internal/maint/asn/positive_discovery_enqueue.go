package asn

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

// EnqueuePositiveDiscovery validates a read-only known-ASN shadow and adds
// eligible net-new observations to the managed findings queue.
func EnqueuePositiveDiscovery(shadowPath, findingsPath, dataDir string, now time.Time) (int, error) {
	rawShadow, err := os.ReadFile(shadowPath)
	if err != nil {
		return 0, err
	}
	shadow, err := DecodeStateJSONStrict(rawShadow)
	if err != nil {
		return 0, fmt.Errorf("invalid known discovery shadow: %w", err)
	}
	if shadow["mode"] != "advisory/shadow" || shadow["automatic_admission"] != false || shadow["production_registry_mutation"] != false {
		return 0, fmt.Errorf("invalid known discovery shadow safety fields")
	}
	queue, ok := shadow["review_queue"].([]any)
	if !ok {
		return 0, fmt.Errorf("invalid known discovery review queue")
	}
	targets, guards, err := readASNMonitorTargets(dataDir)
	if err != nil {
		return 0, err
	}
	known, excluded := map[uint32]bool{}, map[uint32][]netip.Prefix{}
	for _, t := range targets {
		known[t.asn] = true
		for raw := range t.excluded {
			p, e := netip.ParsePrefix(raw)
			if e == nil {
				excluded[t.asn] = append(excluded[t.asn], p)
			}
		}
	}
	priority, err := ReadCAIDASeedProviders(filepath.Join(dataDir, "v41-priority-asns.txt"))
	if err != nil {
		return 0, err
	}
	findings, err := loadFindingsProgress(findingsPath)
	if err != nil {
		return 0, err
	}
	store := findings["findings"].(map[string]any)
	stamp := findingISO(now)
	added := 0
	for _, raw := range queue {
		row, ok := raw.(map[string]any)
		if !ok {
			return 0, fmt.Errorf("invalid known discovery queue row")
		}
		if row["status"] != "REVIEW_NET_NEW" {
			continue
		}
		asn64, err := strconv.ParseUint(fmt.Sprint(row["asn"]), 10, 32)
		if err != nil || asn64 == 0 {
			return 0, fmt.Errorf("invalid known discovery ASN")
		}
		asn := uint32(asn64)
		if row["global_guard"] != false {
			continue
		}
		if guards[asn] || (!priority[asn] && !(row["known_asn"] == true && known[asn])) {
			continue
		}
		sources, ok := row["sources"].([]any)
		if !ok {
			return 0, fmt.Errorf("invalid known discovery sources for AS%d", asn)
		}
		hasSource := false
		for _, s := range sources {
			hasSource = hasSource || s == "ris" || s == "ipverse"
		}
		if !hasSource {
			continue
		}
		cidrs, ok := row["net_new_cidrs"].([]any)
		if !ok || len(cidrs) == 0 {
			return 0, fmt.Errorf("invalid known discovery CIDRs for AS%d", asn)
		}
		prefixes := make([]netip.Prefix, 0, len(cidrs))
		for _, value := range cidrs {
			s, ok := value.(string)
			if !ok {
				return 0, fmt.Errorf("invalid known discovery CIDR for AS%d", asn)
			}
			p, e := netip.ParsePrefix(s)
			if e != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
				return 0, fmt.Errorf("invalid known discovery CIDR %q", s)
			}
			prefixes = append(prefixes, p)
		}
		space, err := ipset.FromPrefixes(prefixes)
		if err != nil || space.IsEmpty() || space.V4.Count() != fmt.Sprint(row["net_new_v4_ips"]) || space.V6.Count() != fmt.Sprint(row["net_new_v6_ips"]) {
			return 0, fmt.Errorf("known discovery address counts do not match CIDRs for AS%d", asn)
		}
		mask, err := ipset.FromPrefixes(excluded[asn])
		if err != nil {
			return 0, err
		}
		space = space.Subtract(mask)
		if space.IsEmpty() {
			continue
		}
		prefixStrings := make([]string, 0, len(space.ToCIDRs()))
		for _, p := range space.ToCIDRs() {
			prefixStrings = append(prefixStrings, p.String())
		}
		sort.Strings(prefixStrings)
		subject, kind := fmt.Sprintf("AS%d", asn), "NEW_PREFIXES_DETECTED"
		key := findingKey(subject, kind)
		if old, ok := store[key].(map[string]any); ok {
			if old["status"] == "CONFIRMED" || old["status"] == "PR_CREATED" || old["corrective_action_status"] == "PR_CREATED" || old["corrective_action_status"] == "PENDING_PR" || old["corrective_action_status"] == "PR_OPEN" {
				continue
			}
			evidence := "Positive discovery REVIEW_NET_NEW: " + fmt.Sprint(prefixStrings)
			oldPrefixes, _ := old["discovery_prefixes"].([]any)
			oldPrefixStrings := make([]string, 0, len(oldPrefixes))
			for _, p := range oldPrefixes {
				oldPrefixStrings = append(oldPrefixStrings, fmt.Sprint(p))
			}
			sort.Strings(oldPrefixStrings)
			if old["status"] != "RECHECK_PENDING" || old["evidence"] != evidence || fmt.Sprint(oldPrefixStrings) != fmt.Sprint(prefixStrings) || researchTime(old["next_recheck"]).After(now) {
				old["status"], old["next_recheck"], old["last_seen"] = "RECHECK_PENDING", stamp, stamp
				old["evidence"], old["discovery_prefixes"] = evidence, prefixStrings
				old["automatic_admission"], old["decision"] = false, "MANUAL_REVIEW"
				added++
			}
			continue
		}
		fp := findingFingerprint(map[string]any{"asn": asn, "type": kind, "prefixes": prefixStrings, "source": "positive-discovery"})
		store[key] = map[string]any{"key": key, "asn": asn, "subject": subject, "type": kind, "first_seen": stamp, "last_seen": stamp,
			"last_researched": "", "severity": "MEDIUM", "evidence": "Positive discovery REVIEW_NET_NEW: " + fmt.Sprint(prefixStrings),
			"discovery_prefixes": prefixStrings, "fingerprint": fp, "policy_fingerprint": "", "rules_version": findingsRules,
			"resolution": "", "recommended_action": "INVESTIGATE_FINDING", "status": "RECHECK_PENDING", "next_recheck": stamp,
			"attempts": 0, "pr_number": nil, "corrective_action_status": "NONE", "automatic_admission": false, "decision": "MANUAL_REVIEW"}
		added++
	}
	if added == 0 {
		return 0, nil
	}
	version, _ := researchCounter(findings["state_version"])
	findings["state_version"], findings["updated_at"] = version+1, stamp
	findings["rules_version"], findings["automatic_admission"], findings["decision"] = findingsRules, false, "MANUAL_REVIEW"
	if err := writeJSON(findingsPath, findings); err != nil {
		return 0, err
	}
	return added, nil
}
