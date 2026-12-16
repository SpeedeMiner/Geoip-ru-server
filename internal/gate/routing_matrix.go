package gate

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

const telegramCIDRURL = "https://core.telegram.org/resources/cidr.txt"

var (
	routingFixtureHeader = []string{"service", "address", "expected", "evidence_type", "evidence_url", "verified_date", "review_after"}
	routingEvidenceTypes = map[string]map[string]bool{
		"DIRECT":  {"OFFICIAL_SERVICE_IP": true, "IANA_TLD_GLUE": true, "OBSERVED_SERVICE_DNS": true, "SNAPSHOT_POLICY": true},
		"PROXY":   {"VERIFIED_IP_UNREACHABLE": true, "TELEGRAM_POLICY_EXCLUSION": true, "SNAPSHOT_POLICY": true},
		"PRIVATE": {"SNAPSHOT_POLICY": true},
	}
	ianaTLDs = map[string]string{
		"https://www.iana.org/domains/root/db/by.html": "BY",
		"https://www.iana.org/domains/root/db/kz.html": "KZ",
	}
)

// RoutingFixtureRow represents one row in v41-routing-fixtures.tsv.
type RoutingFixtureRow struct {
	Service      string
	Address      string
	Expected     string
	EvidenceType string
	EvidenceURL  string
	VerifiedDate string
	ReviewAfter  string
}

// ReadRoutingFixtures validates and returns all rows from v41-routing-fixtures.tsv.
func ReadRoutingFixtures(path, telegramFeedPath string, asOf time.Time, warn io.Writer) ([]RoutingFixtureRow, error) {
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}
	today := asOf.UTC().Truncate(24 * time.Hour)
	if telegramFeedPath == "" {
		telegramFeedPath = ".github/data/v41-telegram-official-cidrs.txt"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil || !slices.Equal(header, routingFixtureHeader) {
		return nil, errors.New("invalid routing fixture schema")
	}
	seen := map[string]bool{}
	var telegram []netip.Prefix
	var out []RoutingFixtureRow
	lineNum := 1
	for {
		rec, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		lineNum++
		if rerr != nil || len(rec) != len(routingFixtureHeader) {
			return nil, fmt.Errorf("%s:%d: missing or malformed field", path, lineNum)
		}
		row := RoutingFixtureRow{
			Service:      rec[0],
			Address:      rec[1],
			Expected:     rec[2],
			EvidenceType: rec[3],
			EvidenceURL:  rec[4],
			VerifiedDate: rec[5],
			ReviewAfter:  rec[6],
		}
		for _, val := range rec {
			if val == "" || val != strings.TrimSpace(val) {
				return nil, fmt.Errorf("%s:%d: missing or malformed field", path, lineNum)
			}
		}
		addr, aerr := netip.ParseAddr(row.Address)
		if aerr != nil || addr.String() != row.Address || seen[row.Address] {
			return nil, fmt.Errorf("%s:%d: noncanonical or duplicate address", path, lineNum)
		}
		seen[row.Address] = true
		if !routingEvidenceTypes[row.Expected][row.EvidenceType] {
			return nil, fmt.Errorf("%s:%d: unsupported expectation/evidence", path, lineNum)
		}
		u, uerr := url.Parse(row.EvidenceURL)
		if uerr != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(row.EvidenceURL, " \t\r\n") {
			return nil, fmt.Errorf("%s:%d: invalid evidence URL", path, lineNum)
		}
		if row.EvidenceType == "IANA_TLD_GLUE" {
			if _, ok := ianaTLDs[row.EvidenceURL]; !ok {
				return nil, fmt.Errorf("%s:%d: expected official IANA BY/KZ delegation record", path, lineNum)
			}
		}
		if row.EvidenceType == "TELEGRAM_POLICY_EXCLUSION" {
			if telegram == nil {
				telegram, err = policy.ReadOfficialTelegram(telegramFeedPath)
				if err != nil {
					return nil, err
				}
			}
			covered := false
			for _, n := range telegram {
				if n.Addr().Is4() == addr.Is4() && n.Contains(addr) {
					covered = true
					break
				}
			}
			if row.EvidenceURL != telegramCIDRURL || !covered {
				return nil, fmt.Errorf("%s:%d: address lacks official Telegram policy evidence", path, lineNum)
			}
		}
		verified, e1 := time.Parse(time.DateOnly, row.VerifiedDate)
		review, e2 := time.Parse(time.DateOnly, row.ReviewAfter)
		if e1 != nil || e2 != nil || verified.Format(time.DateOnly) != row.VerifiedDate ||
			review.Format(time.DateOnly) != row.ReviewAfter || verified.After(today) || review.Before(verified) {
			return nil, fmt.Errorf("%s:%d: evidence date requires review", path, lineNum)
		}
		if review.Before(today) && warn != nil {
			fmt.Fprintf(warn, "::warning::Routing fixture review due: %s (%s); classification remains enforced.\n", row.Service, row.Address)
		}
		out = append(out, row)
	}
	if len(out) == 0 {
		return nil, errors.New("routing fixture matrix is empty")
	}
	return out, nil
}

// ValidateRoutingMatrix checks DAT vs RU SRS, PRIVATE SRS, optional RU MRS, and all address fixtures.
func ValidateRoutingMatrix(datPath, ruSRSJSON, privSRSJSON, ruMRSText, fixturesPath, telegramFeedPath, summaryPath string, stdout io.Writer) error {
	rows, err := ReadRoutingFixtures(fixturesPath, telegramFeedPath, time.Time{}, stdout)
	if err != nil {
		return err
	}
	datBytes, err := os.ReadFile(datPath)
	if err != nil {
		return err
	}
	cats, err := emit.DecodeDAT(datBytes)
	if err != nil {
		return err
	}
	ruDAT, hasRU := cats["RU"]
	privDAT, hasPriv := cats["PRIVATE"]
	if len(cats) != 2 || !hasRU || !hasPriv {
		return errors.New("expected RU and PRIVATE categories")
	}
	ruSRS, err := emit.ParseDecompiledSRS(ruSRSJSON)
	if err != nil {
		return err
	}
	privSRS, err := emit.ParseDecompiledSRS(privSRSJSON)
	if err != nil {
		return err
	}
	if ex, mi := ruDAT.Diff(ruSRS); !ex.IsEmpty() || !mi.IsEmpty() {
		return errors.New("RU: SRS coverage differs from DAT")
	}
	if ex, mi := privDAT.Diff(privSRS); !ex.IsEmpty() || !mi.IsEmpty() {
		return errors.New("PRIVATE: SRS coverage differs from DAT")
	}

	var direct, proxy, private, v4, v6, policyProxy, verifiedProxy int
	regionSet := map[string]bool{}
	for _, row := range rows {
		addr := netip.MustParseAddr(row.Address)
		inRU := (addr.Is4() && ruDAT.V4.ContainsAddr(addr)) || (addr.Is6() && ruDAT.V6.ContainsAddr(addr))
		inPriv := (addr.Is4() && privDAT.V4.ContainsAddr(addr)) || (addr.Is6() && privDAT.V6.ContainsAddr(addr))
		actual := "PROXY"
		if inPriv {
			actual = "PRIVATE"
		} else if inRU {
			actual = "DIRECT"
		}
		if actual != row.Expected {
			return fmt.Errorf("routing fixture failed: %s (%s) expected %s", row.Service, row.Address, row.Expected)
		}
		switch row.Expected {
		case "DIRECT":
			direct++
		case "PROXY":
			proxy++
		case "PRIVATE":
			private++
		}
		if addr.Is4() {
			v4++
		} else {
			v6++
		}
		if row.EvidenceType == "IANA_TLD_GLUE" {
			regionSet[ianaTLDs[row.EvidenceURL]] = true
		}
		if row.EvidenceType == "TELEGRAM_POLICY_EXCLUSION" {
			policyProxy++
		}
		if row.EvidenceType == "VERIFIED_IP_UNREACHABLE" {
			verifiedProxy++
		}
	}

	if ruMRSText != "" {
		rawMRS, err := os.ReadFile(ruMRSText)
		if err != nil {
			return err
		}
		mrsSpace, err := emit.ParseMRSCIDRText(string(rawMRS), ruMRSText)
		if err != nil {
			return err
		}
		if ex, mi := mrsSpace.Diff(ruDAT); !ex.IsEmpty() || !mi.IsEmpty() {
			return errors.New("MRS coverage differs from DAT RU")
		}
		for _, row := range rows {
			addr := netip.MustParseAddr(row.Address)
			inMRS := (addr.Is4() && mrsSpace.V4.ContainsAddr(addr)) || (addr.Is6() && mrsSpace.V6.ContainsAddr(addr))
			if inMRS != (row.Expected == "DIRECT") {
				return fmt.Errorf("MRS fixture failed for %s", row.Service)
			}
		}
	}

	regions := make([]string, 0, len(regionSet))
	for k := range regionSet {
		regions = append(regions, k)
	}
	sort.Strings(regions)
	regText := "none"
	if len(regions) > 0 {
		regText = strings.Join(regions, ", ")
	}
	msg := fmt.Sprintf("### Routing fixtures: PASS (%d addresses)\n\nIPv4=%d, IPv6=%d, DIRECT=%d, PROXY=%d, PRIVATE=%d. IANA TLD controls: %s. Telegram policy exclusions=%d, reviewed IP-level unreachability=%d. Policy fixtures check client classification, not live access from Russia.\n",
		len(rows), v4, v6, direct, proxy, private, regText, policyProxy, verifiedProxy)
	if summaryPath != "" {
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, werr := io.WriteString(f, msg)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			return errors.Join(werr, cerr)
		}
	}
	if stdout != nil {
		_, _ = io.WriteString(stdout, msg)
	}
	return nil
}
