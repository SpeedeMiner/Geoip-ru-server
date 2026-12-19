package emit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"google.golang.org/protobuf/proto"
)

// ArtifactDigest describes a single emitted file with byte count and SHA-256.
type ArtifactDigest struct {
	Name   string `json:"name"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeAtomicLF(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeChecksumSidecar(outDir, filename string, data []byte) (ArtifactDigest, error) {
	name := filename + ".sha256sum"
	content := []byte(fmt.Sprintf("%s  %s\n", sha256Hex(data), filename))
	if err := writeAtomicLF(filepath.Join(outDir, name), content); err != nil {
		return ArtifactDigest{}, err
	}
	return ArtifactDigest{
		Name:   name,
		Bytes:  len(content),
		SHA256: sha256Hex(content),
	}, nil
}

// EncodeDAT encodes PRIVATE and RU into canonical deterministic v2ray GeoIPList protobuf.
// Categories are emitted in strict sorted order ("PRIVATE", then "RU"), and CIDRs come
// strictly sorted and collapsed from Set32.ToCIDRs() followed by Set128.ToCIDRs().
func EncodeDAT(private, ru ipset.Space) ([]byte, error) {
	list := &router.GeoIPList{}
	for _, item := range []struct {
		code string
		sp   ipset.Space
	}{
		{"PRIVATE", private},
		{"RU", ru},
	} {
		if item.sp.IsEmpty() {
			return nil, fmt.Errorf("cannot encode empty GeoIP category %s", item.code)
		}
		entry := &router.GeoIP{CountryCode: item.code}
		for _, p := range item.sp.V4.ToCIDRs() {
			a := p.Addr().As4()
			ip := make([]byte, 4)
			copy(ip, a[:])
			entry.Cidr = append(entry.Cidr, &router.CIDR{Ip: ip, Prefix: uint32(p.Bits())})
		}
		for _, p := range item.sp.V6.ToCIDRs() {
			a := p.Addr().As16()
			ip := make([]byte, 16)
			copy(ip, a[:])
			entry.Cidr = append(entry.Cidr, &router.CIDR{Ip: ip, Prefix: uint32(p.Bits())})
		}
		list.Entry = append(list.Entry, entry)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(list)
}

// DecodeDAT unmarshals a GeoIPList protobuf and validates canonical non-inverted categories.
func DecodeDAT(data []byte) (map[string]ipset.Space, error) {
	var list router.GeoIPList
	if err := proto.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("unmarshal GeoIPList: %w", err)
	}
	if len(list.Entry) == 0 {
		return nil, fmt.Errorf("GeoIPList has no entries")
	}
	out := make(map[string]ipset.Space, len(list.Entry))
	for _, entry := range list.Entry {
		if entry.InverseMatch {
			return nil, fmt.Errorf("inverted GeoIP category %q is unsupported", entry.CountryCode)
		}
		code := entry.CountryCode
		if code == "" {
			return nil, fmt.Errorf("empty GeoIP category code")
		}
		if _, dup := out[code]; dup {
			return nil, fmt.Errorf("duplicate GeoIP category %q", code)
		}
		prefixes := make([]netip.Prefix, 0, len(entry.Cidr))
		for _, c := range entry.Cidr {
			var addr netip.Addr
			switch len(c.Ip) {
			case 4:
				var b [4]byte
				copy(b[:], c.Ip)
				addr = netip.AddrFrom4(b)
			case 16:
				var b [16]byte
				copy(b[:], c.Ip)
				addr = netip.AddrFrom16(b)
			default:
				return nil, fmt.Errorf("invalid IP length %d in category %s", len(c.Ip), code)
			}
			if int(c.Prefix) > addr.BitLen() {
				return nil, fmt.Errorf("invalid prefix length %d in category %s", c.Prefix, code)
			}
			p := netip.PrefixFrom(addr, int(c.Prefix))
			if p != p.Masked() {
				return nil, fmt.Errorf("non-canonical CIDR %s in category %s", p, code)
			}
			prefixes = append(prefixes, p)
		}
		sp, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			return nil, fmt.Errorf("build space for %s: %w", code, err)
		}
		out[code] = sp
	}
	return out, nil
}

// WriteDAT emits geoip_RU.dat and geoip_RU.dat.sha256sum and performs read-back verification.
func WriteDAT(outDir string, private, ru ipset.Space) (ArtifactDigest, ArtifactDigest, error) {
	payload, err := EncodeDAT(private, ru)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	decoded, err := DecodeDAT(payload)
	if err != nil {
		return ArtifactDigest{}, ArtifactDigest{}, err
	}
	if len(decoded) != 2 {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("DAT read-back expected 2 categories, got %d", len(decoded))}
	}
	if extra, missing := decoded["PRIVATE"].Diff(private); !extra.IsEmpty() || !missing.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("DAT read-back PRIVATE SymDiff non-zero")}
	}
	if extra, missing := decoded["RU"].Diff(ru); !extra.IsEmpty() || !missing.IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 2, Err: fmt.Errorf("DAT read-back RU SymDiff non-zero")}
	}
	if !decoded["RU"].Intersect(decoded["PRIVATE"]).IsEmpty() {
		return ArtifactDigest{}, ArtifactDigest{}, &replay.ExitCodeError{Code: 3, Err: fmt.Errorf("DAT read-back RU intersects PRIVATE")}
	}
	const name = "geoip_RU.dat"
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
