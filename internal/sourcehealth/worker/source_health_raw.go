package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var healthIANANote = regexp.MustCompile(`[\s\p{Z}]*\[[0-9]+\]`)
var healthV2FlySidecar = regexp.MustCompile(`^([0-9a-fA-F]{64})[ \t\r\n\v\f]+\*?geoip\.dat$`)

func readHealthIANA(spec healthBlockSpec, family int) (healthInventory, error) {
	raw, err := os.ReadFile(spec.Path)
	if err != nil || !utf8.Valid(raw) {
		return nil, errors.New("invalid IANA source encoding")
	}
	reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff"))))
	reader.FieldsPerRecord, reader.LazyQuotes = 10, true
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, []string{
		"Address Block", "Name", "RFC", "Allocation Date", "Termination Date", "Source",
		"Destination", "Forwardable", "Globally Reachable", "Reserved-by-Protocol",
	}) {
		return nil, errors.New("invalid IANA CSV schema")
	}
	groups, seen := make(healthInventory), make(healthPrefixSet)
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || row[1] == "" || row[2] == "" {
			return nil, errors.New("invalid IANA CSV row")
		}
		reach := strings.TrimSpace(healthIANANote.ReplaceAllString(row[8], ""))
		switch reach {
		case "True", "False", "N/A":
		case "":
			if row[4] == "" {
				return nil, errors.New("unterminated IANA record lacks reachability")
			}
			reach = "terminated"
		default:
			return nil, errors.New("invalid IANA reachability")
		}
		name := spec.Name + ":" + reach
		if groups[name] == nil {
			groups[name] = make(healthPrefixSet)
		}
		for _, token := range strings.Split(row[0], ",") {
			token = strings.TrimSpace(healthIANANote.ReplaceAllString(token, ""))
			prefix, actualFamily, hostBits, err := parsePythonCIDR(token)
			_, duplicate := seen[prefix]
			if err != nil || actualFamily != family || hostBits || prefix.Bits() == 0 || duplicate {
				return nil, errors.New("invalid or duplicate IANA prefix")
			}
			seen[prefix] = struct{}{}
			groups[name][prefix] = struct{}{}
		}
	}
	if len(groups[spec.Name+":True"]) == 0 || len(groups[spec.Name+":False"]) == 0 {
		return nil, errors.New("incomplete IANA reachability inventory")
	}
	return groups, nil
}

func readHealthW1ZARDZ(filename string) (healthPrefixSet, error) {
	raw, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	text := strings.TrimPrefix(strings.ToValidUTF8(string(raw), "\ufffd"), "\ufeff")
	prefixes := make(healthPrefixSet)
	for line := range strings.FieldsFuncSeq(text, func(r rune) bool {
		return strings.ContainsRune("\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029", r)
	}) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		for _, marker := range []string{"IP-CIDR6,", "IP-CIDR,", "CIDR,", "IPSET,"} {
			if len(line) >= len(marker) && strings.EqualFold(line[:len(marker)], marker) {
				line = strings.TrimSpace(line[len(marker):])
				break
			}
		}
		first := line
		if end := strings.IndexFunc(line, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' }); end >= 0 {
			first = line[:end]
		}
		first = strings.Trim(strings.Trim(strings.Trim(first, `"`), "'"), "[](){}")
		prefix, family, hostBits, err := parsePythonCIDR(first)
		_, duplicate := prefixes[prefix]
		if err != nil || family != 4 || hostBits || prefix.Bits() < 8 || duplicate {
			return nil, errors.New("invalid or duplicate W1ZARDZ prefix")
		}
		prefixes[prefix] = struct{}{}
	}
	if len(prefixes) == 0 {
		return nil, errors.New("empty W1ZARDZ inventory")
	}
	return prefixes, nil
}

func verifyHealthV2FlyChecksum(checksum, dat string) error {
	raw, err := os.ReadFile(checksum)
	if err != nil || bytes.IndexFunc(raw, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		return errors.New("invalid V2Fly checksum encoding")
	}
	matches := healthV2FlySidecar.FindStringSubmatch(strings.TrimSpace(string(raw)))
	if len(matches) != 2 {
		return errors.New("invalid V2Fly checksum")
	}
	sum, _, err := healthFileIdentity(dat)
	if err != nil {
		return err
	}
	if !strings.EqualFold(matches[1], sum) {
		return errors.New("V2Fly checksum mismatch")
	}
	return nil
}

func healthFileIdentity(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	digest := sha256.New()
	size, err := io.Copy(digest, file)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%x", digest.Sum(nil)), size, nil
}

func bindHealthRawInputs(provenance string, bindings map[string]string) error {
	names := slices.Sorted(maps.Keys(bindings))
	if len(names) == 0 {
		return errors.New("empty raw source bindings")
	}
	identities, err := readHealthProvenance(provenance, names, nil)
	if err != nil {
		return err
	}
	for _, name := range names {
		digest, size, err := healthFileIdentity(bindings[name])
		if err != nil {
			return err
		}
		expected := identities[name]
		if !expected.Size.IsInt64() || size != expected.Size.Int64() || digest != expected.SHA256 {
			return &healthWorkerError{"INPUT_BINDING_MISMATCH", name}
		}
	}
	return nil
}
