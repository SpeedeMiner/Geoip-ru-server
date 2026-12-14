package ipset

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
)

// Space holds canonical IPv4 and IPv6 address sets separately.
// IPv4-mapped IPv6 addresses are always stored in V6 and never converted to V4.
type Space struct {
	V4 Set32
	V6 Set128
}

// FamilyHexDigests holds the canonical LF hex interval digests for both families.
type FamilyHexDigests struct {
	IPv4SHA256 string `json:"ipv4_interval_sha256"`
	IPv6SHA256 string `json:"ipv6_interval_sha256"`
}

// FromPrefixes builds a dual-family Space from a mixed slice of IPv4/IPv6 prefixes.
func FromPrefixes(prefixes []netip.Prefix) (Space, error) {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if !p.IsValid() {
			return Space{}, errInvalidPrefix(p)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	s4, err := FromPrefixes32(v4)
	if err != nil {
		return Space{}, err
	}
	s6, err := FromPrefixes128(v6)
	if err != nil {
		return Space{}, err
	}
	return Space{V4: s4, V6: s6}, nil
}

type invalidPrefixError struct{ p netip.Prefix }

func errInvalidPrefix(p netip.Prefix) error { return invalidPrefixError{p: p} }
func (e invalidPrefixError) Error() string {
	return "invalid prefix: " + e.p.String()
}

// IsEmpty reports whether both families are empty.
func (s Space) IsEmpty() bool { return s.V4.IsEmpty() && s.V6.IsEmpty() }

// Equal reports whether both families match exactly.
func (s Space) Equal(other Space) bool {
	return s.V4.Equal(other.V4) && s.V6.Equal(other.V6)
}

// Union returns the union across both families.
func (s Space) Union(other Space) Space {
	return Space{V4: s.V4.Union(other.V4), V6: s.V6.Union(other.V6)}
}

// Subtract returns s \ mask across both families.
func (s Space) Subtract(mask Space) Space {
	return Space{V4: s.V4.Subtract(mask.V4), V6: s.V6.Subtract(mask.V6)}
}

// Intersect returns s ∩ other across both families.
func (s Space) Intersect(other Space) Space {
	return Space{V4: s.V4.Intersect(other.V4), V6: s.V6.Intersect(other.V6)}
}

// SymDiff returns the symmetric difference across both families.
func (s Space) SymDiff(other Space) Space {
	return Space{V4: s.V4.SymDiff(other.V4), V6: s.V6.SymDiff(other.V6)}
}

// Diff returns (added, removed) relative to baseline across both families.
func (s Space) Diff(baseline Space) (added, removed Space) {
	a4, r4 := s.V4.Diff(baseline.V4)
	a6, r6 := s.V6.Diff(baseline.V6)
	return Space{V4: a4, V6: a6}, Space{V4: r4, V6: r6}
}

// ToCIDRs returns canonical IPv4 CIDRs followed by canonical IPv6 CIDRs.
func (s Space) ToCIDRs() []netip.Prefix {
	c4 := s.V4.ToCIDRs()
	c6 := s.V6.ToCIDRs()
	if len(c4) == 0 {
		return c6
	}
	if len(c6) == 0 {
		return c4
	}
	out := make([]netip.Prefix, 0, len(c4)+len(c6))
	out = append(out, c4...)
	out = append(out, c6...)
	return out
}

// BinaryDigest computes the exact SHA-256 binary interval digest compatible
// byte-for-byte with summarizePolicySpace() in geoip-v37-builder/policy_cli.go:
// for each family (0=IPv4/4, 1=IPv6/6):
//   - 1 byte family ID (4 or 6)
//   - 8 bytes BigEndian interval count
//   - 32 bytes per interval (4x uint64 BigEndian: start.hi, start.lo, end.hi, end.lo)
func BinaryDigest(v4 Set32, v6 Set128) string {
	digest := sha256.New()
	var header [9]byte
	var buf [32]byte

	header[0] = 4
	binary.BigEndian.PutUint64(header[1:], uint64(len(v4.ranges)))
	digest.Write(header[:])
	for _, r := range v4.ranges {
		binary.BigEndian.PutUint64(buf[:8], 0)
		binary.BigEndian.PutUint64(buf[8:16], uint64(r.Start))
		binary.BigEndian.PutUint64(buf[16:24], 0)
		binary.BigEndian.PutUint64(buf[24:32], uint64(r.End))
		digest.Write(buf[:])
	}

	header[0] = 6
	binary.BigEndian.PutUint64(header[1:], uint64(len(v6.ranges)))
	digest.Write(header[:])
	for _, r := range v6.ranges {
		binary.BigEndian.PutUint64(buf[:8], r.Start.Hi)
		binary.BigEndian.PutUint64(buf[8:16], r.Start.Lo)
		binary.BigEndian.PutUint64(buf[16:24], r.End.Hi)
		binary.BigEndian.PutUint64(buf[24:32], r.End.Lo)
		digest.Write(buf[:])
	}

	return hex.EncodeToString(digest.Sum(nil))
}

// BinaryDigest returns the PR #190-compatible binary interval digest of s.
func (s Space) BinaryDigest() string {
	return BinaryDigest(s.V4, s.V6)
}

// CanonicalHexDigest returns the LF textual hex digests for both families.
func (s Space) CanonicalHexDigest() FamilyHexDigests {
	return FamilyHexDigests{
		IPv4SHA256: s.V4.CanonicalHexDigest(),
		IPv6SHA256: s.V6.CanonicalHexDigest(),
	}
}
