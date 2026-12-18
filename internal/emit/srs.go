package emit

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var srsMagic = []byte{'S', 'R', 'S', 0x01}

// EncodeSRSv1 encodes an ipset.Space directly into the binary sing-box SRS v1 format
// using zlib BestCompression (pure Go, deterministic across OSes).
func EncodeSRSv1(sp ipset.Space) ([]byte, error) {
	if sp.IsEmpty() {
		return nil, fmt.Errorf("cannot encode empty SRS space")
	}
	r4 := sp.V4.Ranges()
	r6 := sp.V6.Ranges()
	var plain bytes.Buffer
	var uvar [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(uvar[:], 1) // 1 rule
	plain.Write(uvar[:n])
	plain.WriteByte(0x00) // rule type: default
	plain.WriteByte(0x06) // rule item: ip_cidr
	plain.WriteByte(0x01) // ipset version 1
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(r4)+len(r6)))
	plain.Write(lenBuf[:])
	for _, r := range r4 {
		var buf [4]byte
		plain.WriteByte(4)
		binary.BigEndian.PutUint32(buf[:], r.Start)
		plain.Write(buf[:])
		plain.WriteByte(4)
		binary.BigEndian.PutUint32(buf[:], r.End)
		plain.Write(buf[:])
	}
	for _, r := range r6 {
		var buf [16]byte
		plain.WriteByte(16)
		binary.BigEndian.PutUint64(buf[:8], r.Start.Hi)
		binary.BigEndian.PutUint64(buf[8:], r.Start.Lo)
		plain.Write(buf[:])
		plain.WriteByte(16)
		binary.BigEndian.PutUint64(buf[:8], r.End.Hi)
		binary.BigEndian.PutUint64(buf[8:], r.End.Lo)
		plain.Write(buf[:])
	}
	plain.WriteByte(0xff) // end of rule items
	plain.WriteByte(0x00) // invert=false

	var out bytes.Buffer
	out.Write(srsMagic)
	zw, err := zlib.NewWriterLevel(&out, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(plain.Bytes()); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecodeSRSv1 decodes a binary sing-box SRS v1 IP-CIDR rule-set back into ipset.Space.
func DecodeSRSv1(data []byte) (ipset.Space, error) {
	if len(data) < 5 || !bytes.Equal(data[:4], srsMagic) {
		return ipset.Space{}, fmt.Errorf("invalid SRS v1 header")
	}
	zr, err := zlib.NewReader(bytes.NewReader(data[4:]))
	if err != nil {
		return ipset.Space{}, fmt.Errorf("open SRS zlib stream: %w", err)
	}
	defer zr.Close()
	plain, err := io.ReadAll(zr)
	if err != nil {
		return ipset.Space{}, fmt.Errorf("decompress SRS payload: %w", err)
	}
	r := bytes.NewReader(plain)
	ruleCount, err := binary.ReadUvarint(r)
	if err != nil || ruleCount != 1 {
		return ipset.Space{}, fmt.Errorf("unsupported SRS rule count: %d (err=%v)", ruleCount, err)
	}
	ruleType, err := r.ReadByte()
	if err != nil || ruleType != 0x00 {
		return ipset.Space{}, fmt.Errorf("unsupported SRS rule type: 0x%02x", ruleType)
	}
	itemType, err := r.ReadByte()
	if err != nil || itemType != 0x06 {
		return ipset.Space{}, fmt.Errorf("unsupported SRS rule item type: 0x%02x", itemType)
	}
	setVer, err := r.ReadByte()
	if err != nil || setVer != 0x01 {
		return ipset.Space{}, fmt.Errorf("unsupported SRS ipset version: 0x%02x", setVer)
	}
	var count uint64
	if err := binary.Read(r, binary.BigEndian, &count); err != nil {
		return ipset.Space{}, fmt.Errorf("read SRS range count: %w", err)
	}
	var r4 []ipset.Range32
	var r6 []ipset.Range128
	for i := uint64(0); i < count; i++ {
		loLen, err := r.ReadByte()
		if err != nil || (loLen != 4 && loLen != 16) {
			return ipset.Space{}, fmt.Errorf("invalid SRS range start len at %d", i)
		}
		loBytes := make([]byte, loLen)
		if _, err := io.ReadFull(r, loBytes); err != nil {
			return ipset.Space{}, fmt.Errorf("truncated SRS range start at %d", i)
		}
		hiLen, err := r.ReadByte()
		if err != nil || hiLen != loLen {
			return ipset.Space{}, fmt.Errorf("invalid SRS range end len at %d", i)
		}
		hiBytes := make([]byte, hiLen)
		if _, err := io.ReadFull(r, hiBytes); err != nil {
			return ipset.Space{}, fmt.Errorf("truncated SRS range end at %d", i)
		}
		if loLen == 4 {
			lo := binary.BigEndian.Uint32(loBytes)
			hi := binary.BigEndian.Uint32(hiBytes)
			r4 = append(r4, ipset.Range32{Start: lo, End: hi})
		} else {
			lo := ipset.Uint128{Hi: binary.BigEndian.Uint64(loBytes[:8]), Lo: binary.BigEndian.Uint64(loBytes[8:])}
			hi := ipset.Uint128{Hi: binary.BigEndian.Uint64(hiBytes[:8]), Lo: binary.BigEndian.Uint64(hiBytes[8:])}
			r6 = append(r6, ipset.Range128{Start: lo, End: hi})
		}
	}
	// Only a single non-inverted IP-CIDR rule is supported. An inverted
	// rule has the opposite coverage even if its stored ranges are identical.
	end, err := r.ReadByte()
	if err != nil || end != 0xff {
		return ipset.Space{}, fmt.Errorf("invalid SRS rule terminator")
	}
	invert, err := r.ReadByte()
	if err != nil || invert != 0x00 || r.Len() != 0 {
		return ipset.Space{}, fmt.Errorf("invalid or inverted SRS rule end")
	}
	s4, err := ipset.FromRanges32(r4)
	if err != nil {
		return ipset.Space{}, err
	}
	s6, err := ipset.FromRanges128(r6)
	if err != nil {
		return ipset.Space{}, err
	}
	return ipset.Space{V4: s4, V6: s6}, nil
}

// WriteSRS emits <name> and <name>.sha256sum.
// When singBoxPath is non-empty, it compiles and decompiles with the pinned sing-box
// binary (preserving byte-for-byte parity with the official compiler) and verifies
// zero SymDiff on both round-trip decompilation and native DecodeSRSv1.
// When singBoxPath is empty, it uses the pure-Go EncodeSRSv1 encoder.
func WriteSRS(outDir, name string, sp ipset.Space, singBoxPath string) (ArtifactDigest, ArtifactDigest, error) {
	if sp.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("empty space for %s", name)
	}
	var payload []byte
	if singBoxPath != "" {
		tmpDir, err := os.MkdirTemp("", "geoip-srs-*")
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
		defer os.RemoveAll(tmpDir)
		cidrs := sp.ToCIDRs()
		cidrStrs := make([]string, len(cidrs))
		for i, c := range cidrs {
			cidrStrs[i] = c.String()
		}
		srcObj := map[string]any{
			"version": 1,
			"rules":   []map[string]any{{"ip_cidr": cidrStrs}},
		}
		srcBytes, err := json.Marshal(srcObj)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
		srcBytes = append(srcBytes, '\n')
		srcPath := filepath.Join(tmpDir, "source.json")
		binPath := filepath.Join(tmpDir, name)
		decPath := filepath.Join(tmpDir, "decompiled.json")
		if err := os.WriteFile(srcPath, srcBytes, 0644); err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
		if out, err := exec.Command(singBoxPath, "rule-set", "compile", "--output", binPath, srcPath).CombinedOutput(); err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("sing-box compile %s: %w: %s", name, err, string(out))
		}
		if out, err := exec.Command(singBoxPath, "rule-set", "decompile", "--output", decPath, binPath).CombinedOutput(); err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, fmt.Errorf("sing-box decompile %s: %w: %s", name, err, string(out))
		}
		decBytes, err := os.ReadFile(decPath)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
		var decDoc struct {
			Version int `json:"version"`
			Rules   []struct {
				IPCIDR []string `json:"ip_cidr"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(decBytes, &decDoc); err != nil || decDoc.Version != 1 || len(decDoc.Rules) != 1 {
			return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("unexpected decompiled SRS structure for %s", name)}
		}
		prefixes := make([]netip.Prefix, 0, len(decDoc.Rules[0].IPCIDR))
		for _, tok := range decDoc.Rules[0].IPCIDR {
			p, err := netip.ParsePrefix(tok)
			if err != nil {
				return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("invalid CIDR %q in decompiled %s", tok, name)}
			}
			prefixes = append(prefixes, p)
		}
		actual, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
		if extra, missing := actual.Diff(sp); !extra.IsEmpty() || !missing.IsEmpty() {
			return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("SRS round-trip SymDiff non-zero for %s", name)}
		}
		payload, err = os.ReadFile(binPath)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
	} else {
		var err error
		payload, err = EncodeSRSv1(sp)
		if err != nil {
			return ArtifactDigest{}, ArtifactDigest{}, err
		}
	}
	// Always cross-verify binary payload with pure-Go SRS decoder.
	decoded, err := DecodeSRSv1(payload)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("DecodeSRSv1 %s: %w", name, err)}
	}
	if extra, missing := decoded.Diff(sp); !extra.IsEmpty() || !missing.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("SRS binary decode SymDiff non-zero for %s", name)}
	}
	if err := writeAtomicLF(filepath.Join(outDir, name), payload); err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	sidecar, err := writeChecksumSidecar(outDir, name, payload)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	return ArtifactDigest{
		Name:   name,
		Bytes:  len(payload),
		SHA256: sha256Hex(payload),
	}, sidecar, nil
}
