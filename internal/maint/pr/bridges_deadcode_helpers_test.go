package pr

import (
	"fmt"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/planning"
	"sort"
	"strings"
	"time"
)

func planningCandidate(asn uint32, stamp time.Time, org string, v4, v6 []string) map[string]any {
	subject := fmt.Sprintf("AS%d", asn)
	claim := func(source, issuer, dataset, family, kind, value string) map[string]string {
		return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": subject, "object_id": subject, "observed_at": stamp.Format(time.RFC3339Nano), "claim_type": kind, "value": value}
	}
	owner := []map[string]string{claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORGANIZATION_IDENTITY", strings.ToLower(org)), claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", "ORGANIZATION_IDENTITY", strings.ToLower(org))}
	geo := []map[string]string{claim("ripestat:rir-stats-country", "RIR", "DELEGATED", "RIR_REGISTRATION", "REGIONAL_AFFILIATION", "RU"), claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", "REGIONAL_AFFILIATION", "RU")}
	return maintasn.EvaluateResearchCandidate(map[string]any{"asn": asn, "org_name": org, "holder": org, "sources": []string{"rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:announced-prefixes", "peeringdb:net"}, "fetched_at": stamp.Format(time.RFC3339Nano), "ownership_signals": owner, "country_signals": geo, "ipv4_prefixes": v4, "ipv6_prefixes": v6}, nil, nil)
}

func telegramTestCIDRs() []string {
	return []string{"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "149.154.160.0/20", "2001:b28:f23d::/48"}
}

func telegramTestReport(now time.Time) planning.TelegramCIDRReport {
	cidrs := telegramTestCIDRs()
	sort.Strings(cidrs)
	return planning.TelegramCIDRReport{Schema: "v42-telegram-cidr-audit-v1", Status: "DRIFT", GeneratedAt: now.UTC().Format(time.RFC3339), OfficialURL: "https://core.telegram.org/resources/cidr.txt", UpstreamCount: len(cidrs), UpstreamCIDRs: cidrs, Advisory: true}
}
