package policy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

type policyInputFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type policySnapshot struct {
	Files    map[string]policyInputFile `json:"files"`
	AsOf     string                     `json:"as_of"`
	prepared *replay.PreparedReplay
}

func (snapshot policySnapshot) readSmall(name string, limit int64) ([]byte, error) {
	file, ok := snapshot.Files[name]
	if !ok {
		return nil, fmt.Errorf("missing snapshot input %s", name)
	}
	reader, captured, err := snapshot.prepared.OpenVerified(file.Path, file.SHA256, limit)
	if err != nil {
		return nil, err
	}
	if !captured {
		return readSmallPolicyFile(file, limit)
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

type policyCounterfactual struct {
	replace  policyInputs
	status   string
	skipIPv6 bool
}

func readPolicySnapshot(path, digest string) (policySnapshot, error) {
	data, err := readSmallPolicyFile(policyInputFile{path, digest}, 64<<10)
	if err != nil {
		return policySnapshot{}, err
	}
	var snapshot policySnapshot
	if err := policyUniqueJSON(data, &snapshot); err != nil {
		return snapshot, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil {
		return snapshot, err
	}
	if decoder.Decode(new(any)) != io.EOF || len(snapshot.Files) == 0 {
		return snapshot, errors.New("invalid policy snapshot document")
	}
	_, err = time.Parse(time.DateOnly, snapshot.AsOf)
	return snapshot, err
}

func readSmallPolicyFile(file policyInputFile, limit int64) ([]byte, error) {
	reader, err := os.Open(file.Path)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("policy snapshot input too large")
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), file.SHA256) {
		return nil, errors.New("policy snapshot SHA-256 mismatch")
	}
	return data, nil
}

func (snapshot policySnapshot) scan(name string, visit func(string) error) error {
	file, ok := snapshot.Files[name]
	if !ok {
		return fmt.Errorf("missing snapshot input %s", name)
	}
	reader, captured, err := snapshot.prepared.OpenVerified(file.Path, file.SHA256, 512<<20)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if captured {
		defer reader.Close()
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 1024), 4<<20)
		for line := 1; scanner.Scan(); line++ {
			if err := visit(scanner.Text()); err != nil {
				return fmt.Errorf("%s: policy input line %d: %w", name, line, err)
			}
		}
		return scanner.Err()
	}
	if err := scanPolicyFile(file.Path, file.SHA256, 512<<20, visit); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (snapshot policySnapshot) table(name string, delim rune, columns []string, visit func([]string) error) error {
	_, ok := snapshot.Files[name]
	if !ok {
		return fmt.Errorf("missing snapshot table %s", name)
	}
	data, err := snapshot.readSmall(name, 32<<20)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
	reader.Comma = delim
	// Python csv accepts literal quotes within unquoted fields in the
	// retained registries. Required fields and row lengths remain checked.
	reader.LazyQuotes = true
	header, err := reader.Read()
	if err != nil {
		return fmt.Errorf("%s header: %w", name, err)
	}
	// Operator metadata is optional for three-column tables.
	if name == "operators" {
		optional := []string{"checked_on", "review_after", "evidence_url"}
		present := 0
		for _, col := range optional {
			for _, field := range header {
				if field == col {
					present++
				}
			}
		}
		if present != 0 && present != len(optional) {
			return fmt.Errorf("incomplete operator metadata columns")
		}
		if present != 0 {
			columns = append(append([]string(nil), columns...), optional...)
		}
	}
	positions := make([]int, len(columns))
	for i, name := range columns {
		count := 0
		for j, field := range header {
			if field == name {
				positions[i] = j
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("missing or repeated snapshot column %s", name)
		}
	}
	values := make([]string, len(positions))
	for {
		record, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for i, position := range positions {
			values[i] = record[position]
		}
		if err := visit(values); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
}
