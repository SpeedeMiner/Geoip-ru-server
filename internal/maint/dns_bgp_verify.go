package maint

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type routingVerification struct {
	Domain          string `json:"domain"`
	Family          string `json:"family"`
	IP              string `json:"ip"`
	Outcome         string `json:"outcome"`
	ObservedRun     string `json:"observed_run"`
	ObservedAttempt int    `json:"observed_attempt"`
	VerifiedRun     string `json:"verified_run,omitempty"`
	Status          string `json:"status"`
	Reason          string `json:"reason"`
}

func routingRunID(run string) (uint64, bool) {
	i := strings.LastIndexByte(run, '/')
	if i < 0 {
		return 0, false
	}
	id, err := strconv.ParseUint(run[i+1:], 10, 64)
	return id, err == nil && id != 0
}

// verifyRoutingFindings rechecks previously observed IPs against a later,
// manifest-bound DAT. It verifies address membership, not the cause of a change.
func verifyRoutingFindings(previous []routingVerification, findings []map[string]any, ru ipset.Space, manifest *replay.ReleaseManifest, policies map[string]string) []routingVerification {
	key := func(d, family, ip, outcome string) string {
		return fmt.Sprintf("%s\x00%s\x00%s\x00%s", d, family, ip, outcome)
	}
	items := map[string]routingVerification{}
	currentRun, currentOK := routingRunID(manifest.WorkflowRun)
	for _, v := range previous {
		addr, err := netip.ParseAddr(v.IP)
		if err != nil || (v.Family == "ipv4") != addr.Is4() || (v.Family != "ipv4" && v.Family != "ipv6") || (v.Outcome != "FP" && v.Outcome != "FN") {
			continue
		}
		if v.Status != "RESOLVED" {
			oldRun, oldOK := routingRunID(v.ObservedRun)
			switch {
			case (v.Outcome == "FN" && policies[v.Domain] != "DIRECT_REQUIRED") || (v.Outcome == "FP" && policies[v.Domain] != "PROXY_REQUIRED"):
				v.Status, v.Reason = "WAITING_POLICY_REVIEW", "Expected domain policy changed or is unavailable"
			case !oldOK || !currentOK:
				v.Status, v.Reason = "WAITING_RELEASE_ID", "A comparable immutable release identity is unavailable"
			case currentRun < oldRun || (currentRun == oldRun && manifest.RunAttempt < v.ObservedAttempt):
				v.Status, v.Reason = "WAITING_NEWER_RELEASE", "Current release predates the observation"
			case currentRun == oldRun && manifest.RunAttempt == v.ObservedAttempt:
				v.Status, v.Reason = "WAITING_NEWER_RELEASE", "No later release has been observed"
			default:
				inRU := (addr.Is4() && ru.V4.ContainsAddr(addr)) || (addr.Is6() && ru.V6.ContainsAddr(addr))
				v.VerifiedRun = manifest.WorkflowRun
				if (v.Outcome == "FN" && inRU) || (v.Outcome == "FP" && !inRU) {
					v.Status, v.Reason = "RESOLVED", "Address membership matches the expected policy in a later release"
				} else {
					v.Status, v.Reason = "WAITING_FIX", "Address membership still disagrees with the expected policy"
				}
			}
		}
		items[key(v.Domain, v.Family, v.IP, v.Outcome)] = v
	}
	for _, f := range findings {
		domain, _ := f["domain"].(string)
		family, _ := f["family"].(string)
		ip, _ := f["ip"].(string)
		outcome, _ := f["outcome"].(string)
		k := key(domain, family, ip, outcome)
		if old, ok := items[k]; ok && old.Status != "RESOLVED" {
			continue
		}
		items[k] = routingVerification{Domain: domain, Family: family, IP: ip, Outcome: outcome, ObservedRun: manifest.WorkflowRun, ObservedAttempt: manifest.RunAttempt, Status: "WAITING_NEWER_RELEASE", Reason: "No later release has been observed"}
	}
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]routingVerification, 0, len(keys))
	for _, k := range keys {
		out = append(out, items[k])
	}
	return out
}
