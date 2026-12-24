package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// VerifyCoreGlobalGuard independently reconstructs P10/P11 from a strict replay
// selected by the caller, and checks the actual candidate sidecar and DAT.
// No legacy normalized sets or third-party inputs are required.
func VerifyCoreGlobalGuard(inputsDir, dataDir, indexDir, normalizedDir, manifestPath, datPath string) error {
	return verifyCoreGlobalGuard(inputsDir, dataDir, indexDir, normalizedDir, manifestPath, datPath, nil)
}

func verifyCoreGlobalGuard(inputsDir, dataDir, indexDir, normalizedDir, manifestPath, datPath string, ctx *PrePublishContext) error {
	if inputsDir == "" || dataDir == "" || indexDir == "" {
		return errors.New("Core global guard requires bound raw, registry and BGP inputs")
	}
	replayDir := filepath.Dir(indexDir)
	if filepath.Base(indexDir) != "loo-bgp-index" {
		return errors.New("Core global guard requires the bound replay BGP index")
	}
	var man map[string]json.RawMessage
	var err error
	if ctx != nil {
		man = ctx.manifest
	} else {
		raw, readErr := os.ReadFile(manifestPath)
		if readErr != nil {
			return readErr
		}
		if err := json.Unmarshal(raw, &man); err != nil {
			return err
		}
	}
	var core bool
	if ctx != nil {
		core, err = coreGuardProfileWithReader(man, normalizedDir, ctx.readFile)
	} else {
		core, err = coreGuardProfile(man, normalizedDir)
	}
	if err != nil || !core {
		return errors.New("Core global guard requires the bound Core overlay contract")
	}
	var asOf, outputSHA, provenanceSHA string
	if json.Unmarshal(man["review_as_of"], &asOf) != nil ||
		json.Unmarshal(man["output_sha256"], &outputSHA) != nil ||
		json.Unmarshal(man["input_provenance_sha256"], &provenanceSHA) != nil {
		return errors.New("missing Core guard generation binding")
	}
	for path, want := range map[string]string{
		datPath: outputSHA,
		filepath.Join(inputsDir, "geoip_RU_input_provenance.tsv"): provenanceSHA,
	} {
		var got string
		var err error
		if ctx != nil && snapshotKey(path) == snapshotKey(datPath) {
			dat, datErr := ctx.dat(datPath)
			got, err = dat.sha, datErr
		} else {
			got, err = replay.SHA256FileHex(path)
		}
		if err != nil || got != want {
			return fmt.Errorf("Core guard generation SHA-256 mismatch: %s", path)
		}
	}
	coreBlocks, err := replay.VerifiedCoreGuardReplayProfile(inputsDir, dataDir, replayDir, asOf)
	if err != nil {
		return err
	}
	var guard struct {
		Schema      int    `json:"schema"`
		RegistrySHA string `json:"registry_sha256"`
		IPverseSHA  string `json:"ipverse_sha256"`
		RISSHA      string `json:"ris_inputs_sha256"`
	}
	if json.Unmarshal(man["global_infrastructure_guard"], &guard) != nil || guard.Schema != 2 {
		return errors.New("missing Core P10 guard record")
	}
	for path, want := range map[string]string{
		filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"): guard.RegistrySHA,
		filepath.Join(inputsDir, replay.IPverseArchiveName):          guard.IPverseSHA,
		filepath.Join(inputsDir, "v41-riswhois-inputs.tar.gz"):       guard.RISSHA,
	} {
		got, err := replay.SHA256FileHex(path)
		if err != nil || got != want {
			return fmt.Errorf("Core guard input SHA-256 mismatch: %s", path)
		}
	}
	var snapshot policy.Snapshot
	if coreBlocks && string(man["pipeline_contract"]) == `"v42-core-v2"` {
		snapshot, err = policy.BindNativeCoreSnapshotFromDir(inputsDir, indexDir, dataDir, asOf, replayDir)
	} else if coreBlocks {
		snapshot, err = policy.BindCoreBlockSnapshotFromDir(inputsDir, indexDir, dataDir, asOf, replayDir)
	} else {
		snapshot, err = policy.BindSnapshotFromDir(inputsDir, indexDir, dataDir, asOf, replayDir)
	}
	if err != nil {
		return err
	}
	pre, _, err := ReadStrictDAT(filepath.Join(filepath.Dir(manifestPath), "v41-global-pre-guard.dat"))
	if err != nil {
		return err
	}
	var final map[string]ipset.Space
	if ctx != nil {
		dat, datErr := ctx.dat(datPath)
		if datErr != nil {
			return datErr
		}
		final = dat.categories
	} else {
		final, _, err = ReadStrictDAT(datPath)
		if err != nil {
			return err
		}
	}
	if !sameGuardSpace(pre["PRIVATE"], final["PRIVATE"]) || !pre["RU"].Intersect(pre["PRIVATE"]).IsEmpty() {
		return errors.New("Core pre-guard PRIVATE mismatch or overlap")
	}
	masks, err := policy.ReconstructCoreGuardMasksProfile(snapshot, pre["RU"], coreBlocks)
	if err != nil {
		return err
	}
	prefixes, err := readCIDRList(filepath.Join(filepath.Dir(manifestPath), "v41-global-geoip-exclusions.txt"), true)
	if err != nil {
		return err
	}
	p10, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		return err
	}
	return checkCoreGuardOutput(man, pre["RU"], final["RU"], p10, masks)
}

func sameGuardSpace(a, b ipset.Space) bool {
	added, removed := a.Diff(b)
	return added.IsEmpty() && removed.IsEmpty()
}

func checkCoreGuardOutput(man map[string]json.RawMessage, pre, final, sidecar ipset.Space, masks policy.CoreGuardMasks) error {
	var p10 struct {
		MaskSHA256       string            `json:"mask_sha256"`
		RemovedAddresses map[string]string `json:"removed_addresses"`
		RemovedCIDRs     map[string]int    `json:"removed_cidrs"`
	}
	if json.Unmarshal(man["global_infrastructure_guard"], &p10) != nil ||
		p10.MaskSHA256 != policy.CoreGuardMaskSHA256(masks.P10) ||
		!maps.Equal(p10.RemovedAddresses, map[string]string{"ipv4": masks.P10.V4.Count(), "ipv6": masks.P10.V6.Count()}) ||
		!maps.Equal(p10.RemovedCIDRs, map[string]int{"ipv4": len(masks.P10.V4.ToCIDRs()), "ipv6": len(masks.P10.V6.ToCIDRs())}) ||
		!sameGuardSpace(sidecar, masks.P10) {
		return errors.New("Core P10 exact mask mismatch")
	}
	var p11 struct {
		StatusCode       string `json:"status_code"`
		MaskSHA256       string `json:"mask_sha256"`
		RemovedAddresses string `json:"removed_addresses"`
		RemovedCIDRs     *int   `json:"removed_cidrs"`
	}
	if json.Unmarshal(man["unobserved_non_regional_ipv6_guard"], &p11) != nil {
		return errors.New("missing Core P11 guard record")
	}
	if masks.P11Status != "APPLIED" || p11.StatusCode != "APPLIED" {
		return fmt.Errorf("Core P11 not applied: reconstructed=%s declared=%s", masks.P11Status, p11.StatusCode)
	}
	if p11.MaskSHA256 != policy.CoreGuardMaskSHA256(masks.P11) ||
		p11.RemovedAddresses != masks.P11.V6.Count() ||
		p11.RemovedCIDRs == nil || *p11.RemovedCIDRs != len(masks.P11.V6.ToCIDRs()) {
		return errors.New("Core P11 exact mask mismatch")
	}
	if !sameGuardSpace(pre.Subtract(masks.P10).Subtract(masks.P11), final) {
		return errors.New("Core post-guard RU differs from independent P10/P11 result")
	}
	return nil
}
