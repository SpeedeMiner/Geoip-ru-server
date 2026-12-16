package replay

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

const (
	IPverseArchiveName        = "as-ip-blocks.tar.gz"
	IPverseMinBytes           = 5_000_000
	IPverseMaxBytes           = 64 << 20
	IPverseMinRecords         = 10_000
	IPverseDefaultMaxExpanded = bgpindex.IPverseMaxExpandedBytes
	ipverseMaxMembers         = 1_000_000
	ipverseMaxRecordBytes     = 16 << 20
)

var (
	ipverseASNRe     = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	ipverseCountRe   = regexp.MustCompile(`^[0-9]{1,8}$`)
	ipverseSnapTagRe = regexp.MustCompile(`^(?:v41\.(?:0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]{1,20}\.[0-9]{1,10})\n$`)
)

// ReadSnapshotTagFile validates geoip_RU_ipverse_snapshot_tag.txt (<=256 bytes, exact snapshot tag + LF).
func ReadSnapshotTagFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil {
		return "", err
	}
	if len(buf) > 256 || !ipverseSnapTagRe.Match(buf) {
		return "", errors.New("invalid snapshot archive tag in release commit")
	}
	return strings.TrimSuffix(string(buf), "\n"), nil
}

// IPverseProvenanceRecord extracts the single downloaded as-ip-blocks.tar.gz row from provenance TSV.
func IPverseProvenanceRecord(provenancePath string) (fetchURL, digest string, size int64, err error) {
	raw, err := readFileBounded(provenancePath, MaxProvenanceBytes)
	if err != nil {
		return "", "", 0, err
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil || !slices.Equal(header, provenanceHeader) {
		return "", "", 0, errors.New("unexpected source provenance TSV header")
	}
	var matched [][]string
	for {
		row, rerr := r.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", "", 0, rerr
		}
		if len(row) > 1 && row[1] == IPverseArchiveName {
			matched = append(matched, row)
		}
	}
	if len(matched) != 1 || len(matched[0]) != 6 {
		return "", "", 0, fmt.Errorf("expected one complete provenance row for %s", IPverseArchiveName)
	}
	row := matched[0]
	fetchURL, digest, countStr, status := row[2], row[3], row[4], row[5]
	if status != "downloaded" || !isValidSHA256Hex(digest) || !ipverseCountRe.MatchString(countStr) {
		return "", "", 0, fmt.Errorf("invalid downloaded provenance for %s", IPverseArchiveName)
	}
	size, err = strconv.ParseInt(countStr, 10, 64)
	if err != nil || size < IPverseMinBytes || size > IPverseMaxBytes {
		return "", "", 0, fmt.Errorf("invalid compressed size for %s: %d", IPverseArchiveName, size)
	}
	u, perr := url.Parse(fetchURL)
	if perr != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(fetchURL, " \t\r\n") {
		return "", "", 0, errors.New("archive provenance URL must be a credential-free HTTPS URL")
	}
	return fetchURL, digest, size, nil
}

// VerifyIPverseArchive validates compressed size, SHA-256, and non-empty gzip stream against provenance.
func VerifyIPverseArchive(provenancePath, archivePath string) error {
	_, wantSHA, wantSize, err := IPverseProvenanceRecord(provenancePath)
	if err != nil {
		return err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var total int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > wantSize {
				return errors.New("ipverse archive exceeds the recorded compressed size")
			}
			_, _ = h.Write(buf[:n])
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if total != wantSize {
		return fmt.Errorf("ipverse archive size mismatch: %d != %d", total, wantSize)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if gotSHA != wantSHA {
		return fmt.Errorf("ipverse archive SHA-256 mismatch: %s != %s", gotSHA, wantSHA)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	var probe [1]byte
	n, rerr := gz.Read(probe[:])
	if n == 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
		return errors.New("ipverse archive has no gzip payload")
	}
	return nil
}

type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, errors.New("ipverse archive exceeds expanded byte limit")
	}
	return n, err
}

// ValidateIPverseArchive performs bounded structural and JSON-schema verification of as-ip-blocks.tar.gz.
func ValidateIPverseArchive(archivePath string, minBytes, minRecords, maxExpanded int64) error {
	if minBytes <= 0 {
		minBytes = IPverseMinBytes
	}
	if minRecords <= 0 {
		minRecords = IPverseMinRecords
	}
	if maxExpanded <= 0 {
		maxExpanded = IPverseDefaultMaxExpanded
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return err
	}
	if info.Size() < minBytes || info.Size() > IPverseMaxBytes {
		return errors.New("invalid compressed size for ipverse archive")
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	br := &boundedReader{r: gz, left: maxExpanded}
	tr := tar.NewReader(br)
	seen := make(map[uint32]bool)
	members := 0
	for {
		hdr, terr := tr.Next()
		if errors.Is(terr, io.EOF) {
			break
		}
		if terr != nil {
			return fmt.Errorf("invalid ipverse tar header: %w", terr)
		}
		members++
		if members > ipverseMaxMembers {
			return errors.New("ipverse archive contains too many members")
		}
		// archive/tar exposes global PAX headers as metadata members, unlike
		// Python tarfile. Git archive emits a global commit comment. Do not
		// count it as an ASN record or accept global path/size overrides.
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			for key := range hdr.PAXRecords {
				switch key {
				case "comment", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname":
				default:
					return fmt.Errorf("unsupported ipverse global PAX field: %q", key)
				}
			}
			continue
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		parts := strings.Split(strings.Trim(name, "/"), "/")
		if name == "" || strings.HasPrefix(hdr.Name, "/") || slices.Contains(parts, "..") ||
			(hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA && hdr.Typeflag != tar.TypeDir) {
			return fmt.Errorf("invalid ipverse archive member: %q", hdr.Name)
		}
		if len(parts) < 3 || parts[len(parts)-3] != "as" || parts[len(parts)-1] != "aggregated.json" {
			continue
		}
		isFile := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
		asnPart := parts[len(parts)-2]
		if !isFile || hdr.Size <= 0 || hdr.Size > ipverseMaxRecordBytes || !ipverseASNRe.MatchString(asnPart) {
			return fmt.Errorf("invalid ipverse aggregate member: %q", hdr.Name)
		}
		asn64, perr := strconv.ParseUint(asnPart, 10, 32)
		if perr != nil || asn64 == 0 || seen[uint32(asn64)] {
			return fmt.Errorf("invalid or duplicate ipverse ASN: %s", asnPart)
		}
		asn := uint32(asn64)
		raw, rerr := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if rerr != nil || int64(len(raw)) != hdr.Size {
			return fmt.Errorf("invalid ipverse aggregate payload: %q", hdr.Name)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("invalid ipverse JSON schema: %q", hdr.Name)
		}
		var asnVal json.Number
		if err := json.Unmarshal(doc["asn"], &asnVal); err != nil {
			return fmt.Errorf("invalid ipverse JSON schema: %q", hdr.Name)
		}
		parsedASN, aerr := strconv.ParseUint(asnVal.String(), 10, 64)
		if aerr != nil || parsedASN != uint64(asn) {
			return fmt.Errorf("invalid ipverse JSON schema: %q", hdr.Name)
		}
		var metadata map[string]any
		if err := json.Unmarshal(doc["metadata"], &metadata); err != nil || metadata == nil {
			return fmt.Errorf("invalid ipverse JSON schema: %q", hdr.Name)
		}
		var prefixes map[string]json.RawMessage
		if err := json.Unmarshal(doc["prefixes"], &prefixes); err != nil || prefixes == nil {
			return fmt.Errorf("invalid ipverse JSON schema: %q", hdr.Name)
		}
		for _, fam := range []string{"ipv4", "ipv6"} {
			var list []any
			if err := json.Unmarshal(prefixes[fam], &list); err != nil || list == nil {
				return fmt.Errorf("invalid ipverse %s array: %q", fam, hdr.Name)
			}
			for _, item := range list {
				if _, ok := item.(string); !ok {
					return fmt.Errorf("invalid ipverse %s array: %q", fam, hdr.Name)
				}
			}
		}
		seen[asn] = true
	}
	// Drain remainder through boundedReader to validate gzip CRC and reject trailing non-zero data.
	buf := make([]byte, 1<<18)
	for {
		n, rerr := br.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return errors.New("ipverse archive contains data after the tar footer")
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if int64(len(seen)) < minRecords {
		return fmt.Errorf("ipverse archive has only %d unique aggregate records", len(seen))
	}
	return nil
}
