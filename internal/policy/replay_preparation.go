package policy

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// ReplayPreparation collects policy evidence while replay parses the registries.
// Use one instance per Run. Complete it only with the manifest from that Run.
type ReplayPreparation struct {
	readers    map[string]*policyRIRReader
	registries map[string]policyRIR
	iana       [2][2]policySpace
	seenIANA   [2]bool
	prepared   *replay.PreparedReplay
}

func NewReplayPreparation() *ReplayPreparation {
	return &ReplayPreparation{readers: make(map[string]*policyRIRReader)}
}

// CaptureFiles identifies snapshot inputs that policy will parse after replay.
func (p *ReplayPreparation) CaptureFiles(inputsDir, dataDir, replayDir string) []string {
	var paths []string
	for _, name := range registryFileBindings {
		paths = append(paths, filepath.Join(dataDir, name))
	}
	indexDir := filepath.Join(replayDir, "loo-bgp-index")
	for _, name := range append(append([]string(nil), indexFileBindings...),
		"ris_routes_v4.tsv", "ris_routes_v6.tsv", "ipv6_guard_ris_strong_prefixes.txt", "ipv6_guard_ris_weak_prefixes.txt") {
		paths = append(paths, filepath.Join(indexDir, name))
	}
	return append(paths, filepath.Join(inputsDir, "telegram-official-cidrs.txt"),
		filepath.Join(replayDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt"))
}

// VisitRIR receives a single already-split delegated row from replay.
func (p *ReplayPreparation) VisitRIR(name string, asOf time.Time, fields []string) error {
	if p.readers == nil {
		return fmt.Errorf("policy replay already completed")
	}
	r := p.readers[name]
	if r == nil {
		r = newPolicyRIRReader(name, asOf)
		p.readers[name] = r
	}
	return r.addFields(fields)
}

// VisitIANA receives the validated prefixes parsed by replay.
func (p *ReplayPreparation) VisitIANA(family int, private, public []netip.Prefix) error {
	if p.prepared != nil {
		return fmt.Errorf("policy replay already completed")
	}
	i := 0
	if family == 128 {
		i = 1
	} else if family != 32 {
		return fmt.Errorf("invalid IANA family %d", family)
	}
	if p.seenIANA[i] {
		return fmt.Errorf("duplicate IANA family %d", family)
	}
	p.iana[i] = [2]policySpace{policySpaceFromPrefixes(private), policySpaceFromPrefixes(public)}
	p.seenIANA[i] = true
	return nil
}

// Complete validates all collected policy evidence and binds it to the replay.
func (p *ReplayPreparation) Complete(manifest *replay.DigestsManifest) error {
	if p == nil || p.prepared != nil || manifest == nil || manifest.PreparedReplay() == nil || !p.seenIANA[0] || !p.seenIANA[1] || len(p.readers) != len(policyRIRNames) {
		return fmt.Errorf("incomplete prepared policy replay")
	}
	p.registries = make(map[string]policyRIR, len(policyRIRNames))
	for _, name := range policyRIRNames {
		r := p.readers[name]
		if r == nil || r.asOf.Format(time.DateOnly) != manifest.AsOf {
			return fmt.Errorf("missing or stale prepared RIR %s", name)
		}
		registry, err := r.finish()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		p.registries[name] = registry
	}
	p.prepared = manifest.PreparedReplay()
	p.readers = nil
	return nil
}
