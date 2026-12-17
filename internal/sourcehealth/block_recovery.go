package sourcehealth

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

// HistoricalBlockInputs are acquired only when restoring the historical
// block profile after a Core generation.
type HistoricalBlockInputs struct {
	Policy, ReleaseManifest, Provenance, Archive string
}

// recoverHistoricalBlocks authenticates the saved historical identity and
// restores its original archive. The immediate predecessor's subnet and
// all other routing-critical sources remain the comparison baseline.
func recoverHistoricalBlocks(input HistoricalBlockInputs, previousDoc map[string]json.RawMessage, previousProvenance, dir string) (map[string]json.RawMessage, string, string, string, error) {
	state := carryBlockDiagnosticState(true, previousDoc, "", "", "")
	if !state.validAnchor() {
		return nil, "", "", "", errors.New("historical block recovery anchor unavailable")
	}
	var release struct {
		Assets map[string]replay.ReleaseAsset `json:"assets"`
	}
	if err := readJSON(input.ReleaseManifest, &release); err != nil {
		return nil, "", "", "", err
	}
	policyAsset := release.Assets["geoip_RU_v41_manifest.json"]
	scope, err := replay.BlockBundleScopeForPolicy(input.Policy, policyAsset)
	if err != nil || scope != replay.BundleScopeBlock || policyAsset.SHA256 != state.PolicySHA {
		return nil, "", "", "", errors.New("historical policy differs from recovery anchor")
	}
	_, historicalDoc, err := loadPolicy(input.Policy, input.Provenance)
	if err != nil {
		return nil, "", "", "", err
	}
	if carryBlockDiagnosticState(false, historicalDoc, state.Release, state.Tag, state.PolicySHA) != state {
		return nil, "", "", "", errors.New("historical advisory baseline differs from recovery anchor")
	}
	for name, path := range map[string]string{
		"geoip_RU_input_provenance.tsv": input.Provenance,
		"v41-block-inputs.tar.gz":       input.Archive,
	} {
		want := release.Assets[name]
		digest, size, err := replay.SHA256File(path)
		if err != nil || size <= 0 || size != want.Bytes || digest != want.SHA256 {
			return nil, "", "", "", errors.New("historical recovery asset differs from release manifest")
		}
	}
	blockRoot := filepath.Join(dir, "historical-block")
	if _, err := replay.RestoreBundle(input.Provenance, input.Archive, blockRoot, replay.BundleScopeBlock, ""); err != nil {
		return nil, "", "", "", err
	}

	// This is a local comparison-only TSV, not a replacement for either
	// authenticated release provenance. Only the omitted historical rows are
	// taken from the historical generation.
	names := append([]string{hostSource}, pinnedBlocks...)
	provenance := filepath.Join(dir, "comparison-provenance.tsv")
	if err := historicalComparisonProvenance(previousProvenance, input.Provenance, provenance, names); err != nil {
		return nil, "", "", "", err
	}
	return historicalDoc, state.Tag, blockRoot, provenance, nil
}

func historicalComparisonProvenance(current, historical, output string, names []string) error {
	header := []string{"SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"}
	read := func(path string) ([][]string, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r := csv.NewReader(f)
		r.Comma = '\t'
		r.FieldsPerRecord = len(header)
		rows, err := r.ReadAll()
		if err != nil || len(rows) == 0 || !slices.Equal(rows[0], header) {
			return nil, errors.New("invalid recovery provenance")
		}
		return rows[1:], nil
	}
	before, err := read(current)
	if err != nil {
		return err
	}
	history, err := read(historical)
	if err != nil {
		return err
	}
	rows := [][]string{header}
	for _, row := range before {
		if slices.Contains(names, row[1]) {
			return errors.New("Core predecessor contains historical comparison member")
		}
		rows = append(rows, row)
	}
	found := make(map[string]bool)
	for _, row := range history {
		if slices.Contains(names, row[1]) {
			if found[row[1]] {
				return errors.New("duplicate historical comparison member")
			}
			found[row[1]] = true
			rows = append(rows, row)
		}
	}
	if len(found) != len(names) {
		return errors.New("missing historical comparison member")
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Comma = '\t'
	err = w.WriteAll(rows)
	return errors.Join(err, f.Close())
}
