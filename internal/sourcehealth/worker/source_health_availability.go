package worker

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

type healthAvailabilityRequest struct {
	Previous  string   `json:"previous"`
	Candidate string   `json:"candidate"`
	Required  []string `json:"required"`
	Advisory  []string `json:"advisory"`
}

type healthAvailabilityRow struct {
	File          string   `json:"file"`
	PreviousBytes *big.Int `json:"previous_bytes"`
	CurrentBytes  *big.Int `json:"current_bytes"`
	Required      bool     `json:"required"`
	NeedsReview   bool     `json:"needs_review"`
}

type healthInputIdentity struct {
	SHA256 string
	Size   *big.Int
}

func readHealthProvenance(path string, required, advisory []string) (map[string]healthInputIdentity, error) {
	raw, err := os.ReadFile(path)
	if err != nil || !utf8.Valid(raw) {
		return nil, errors.New("unreadable source provenance")
	}
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.Comma, reader.FieldsPerRecord, reader.LazyQuotes = '\t', -1, true
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, []string{"SOURCE", "LOCAL_FILE", "FETCH_URL", "SHA256", "BYTES", "STATUS"}) {
		return nil, errors.New("invalid source provenance header")
	}
	found := make(map[string]healthInputIdentity)
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(row) < 2 {
			continue
		}
		name := row[1]
		requiredSource := slices.Contains(required, name)
		if !requiredSource && !slices.Contains(advisory, name) {
			continue
		}
		var count *big.Int
		if len(row) == len(header) && row[5] == "downloaded" && healthSHA256.MatchString(row[3]) &&
			len(row[4]) <= 4300 && bgpindex.IsASCIIDigits(row[4]) {
			count, _ = new(big.Int).SetString(row[4], 10)
		}
		if count == nil || count.Sign() <= 0 || (requiredSource && found[name].Size != nil) {
			if requiredSource {
				return nil, &healthWorkerError{"MANDATORY_PROVENANCE_INVALID", name}
			}
			continue
		}
		found[name] = healthInputIdentity{row[3], count}
	}
	var missing []string
	for _, name := range required {
		if found[name].Size == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) != 0 {
		slices.Sort(missing)
		return nil, &healthWorkerError{"MANDATORY_SOURCE_MISSING", strings.Join(missing, ",")}
	}
	return found, nil
}

func assessHealthAvailability(req healthAvailabilityRequest) ([]healthAvailabilityRow, error) {
	if len(req.Required) == 0 {
		return nil, errors.New("missing required availability inventory")
	}
	before, err := readHealthProvenance(req.Previous, req.Required, req.Advisory)
	if err != nil {
		return nil, err
	}
	after, err := readHealthProvenance(req.Candidate, req.Required, req.Advisory)
	if err != nil {
		return nil, err
	}
	rows := make([]healthAvailabilityRow, 0, len(req.Required)+len(req.Advisory))
	for _, required := range []bool{true, false} {
		names := slices.Clone(req.Required)
		if !required {
			names = slices.DeleteFunc(slices.Clone(req.Advisory), func(name string) bool {
				return slices.Contains(req.Required, name)
			})
		}
		slices.Sort(names)
		for _, name := range names {
			old, current := before[name].Size, after[name].Size
			if old == nil {
				old = new(big.Int)
			}
			if current == nil {
				current = new(big.Int)
			}
			belowHalf := new(big.Int).Lsh(current, 1).Cmp(old) < 0
			rows = append(rows, healthAvailabilityRow{name, old, current, required, belowHalf || (!required && current.Sign() == 0)})
		}
	}
	return rows, nil
}

func runHealthAvailabilityCLI(args []string) error {
	if len(args) != 2 {
		return errors.New("source-health-availability requires a request file and an output directory")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var req healthAvailabilityRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return err
	}
	rows, err := assessHealthAvailability(req)
	var result struct {
		Rows  []healthAvailabilityRow `json:"rows,omitempty"`
		Error *healthWorkerError      `json:"error,omitempty"`
	}
	if err != nil {
		if !errors.As(err, &result.Error) {
			result.Error = &healthWorkerError{"MANDATORY_SOURCE_INVALID", "input"}
		}
	} else {
		result.Rows = rows
	}
	output, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[1], "health-availability.json"), output, 0600)
}
