package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"sort"
	"strconv"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

const (
	MaxDATBytes  = 8 << 20
	MaxRowsRU    = 350_000
	MaxRowsPriv  = 2048
	MinRUPrefix4 = 8
	MinRUPrefix6 = 24
	MaxRUAddrs4  = 64_000_000
	RelBP4       = 50
	RelBP6       = 100
	Floor4       = 4096
	RelCIDRBP4   = 1000
	FloorCIDR4   = 250
	RelCIDRBP6   = 1500
	FloorCIDR6   = 50
)

var (
	maxRUAddrs6 = new(big.Int).Lsh(big.NewInt(1), 111)
	floor6      = new(big.Int).Lsh(big.NewInt(1), 80)
)

type wireField struct {
	tag  uint64
	wire uint64
	num  uint64
	data []byte
}

func readVarint(buf []byte, at int) (uint64, int, error) {
	var res uint64
	for n := 0; n < 10; n++ {
		if at >= len(buf) {
			return 0, 0, errors.New("truncated protobuf varint")
		}
		x := buf[at]
		at++
		if n == 9 && x > 1 {
			return 0, 0, errors.New("protobuf varint overflow")
		}
		res |= uint64(x&127) << (7 * n)
		if x < 128 {
			return res, at, nil
		}
	}
	return 0, 0, errors.New("protobuf varint overflow")
}

func decodeWireFields(buf []byte) ([]wireField, error) {
	var out []wireField
	at := 0
	for at < len(buf) {
		key, next, err := readVarint(buf, at)
		if err != nil {
			return nil, err
		}
		at = next
		tag, wire := key>>3, key&7
		if tag == 0 {
			return nil, errors.New("zero protobuf field")
		}
		switch wire {
		case 0:
			num, next, err := readVarint(buf, at)
			if err != nil {
				return nil, err
			}
			at = next
			out = append(out, wireField{tag: tag, wire: wire, num: num})
		case 2:
			size, next, err := readVarint(buf, at)
			if err != nil {
				return nil, err
			}
			at = next
			if size > uint64(len(buf)-at) {
				return nil, errors.New("truncated protobuf field")
			}
			out = append(out, wireField{tag: tag, wire: wire, data: buf[at : at+int(size)]})
			at += int(size)
		default:
			return nil, fmt.Errorf("unexpected protobuf wire type %d", wire)
		}
	}
	return out, nil
}

func decodeStrictCIDR(buf []byte) (netip.Prefix, error) {
	fields, err := decodeWireFields(buf)
	if err != nil {
		return netip.Prefix{}, err
	}
	var ipBytes []byte
	var hasIP bool
	var prefix uint64
	var hasPrefix bool
	for _, f := range fields {
		switch f.tag {
		case 1:
			if hasIP || f.wire != 2 {
				return netip.Prefix{}, errors.New("invalid or duplicate CIDR field")
			}
			ipBytes = f.data
			hasIP = true
		case 2:
			if hasPrefix || f.wire != 0 {
				return netip.Prefix{}, errors.New("invalid or duplicate CIDR field")
			}
			prefix = f.num
			hasPrefix = true
		default:
			return netip.Prefix{}, errors.New("invalid or duplicate CIDR field")
		}
	}
	if !hasIP {
		return netip.Prefix{}, errors.New("CIDR missing IP")
	}
	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.Prefix{}, errors.New("invalid CIDR IP length")
	}
	if prefix == 0 {
		return netip.Prefix{}, errors.New("default route not allowed")
	}
	if prefix > uint64(addr.BitLen()) {
		return netip.Prefix{}, errors.New("CIDR prefixlen out of range")
	}
	p := netip.PrefixFrom(addr, int(prefix))
	if p != p.Masked() {
		return netip.Prefix{}, errors.New("non-canonical CIDR host bits")
	}
	return p, nil
}

func bigCountV6(sp ipset.Space) *big.Int {
	v, _ := new(big.Int).SetString(sp.V6.Count(), 10)
	if v == nil {
		return new(big.Int)
	}
	return v
}

func countV4(sp ipset.Space) uint64 {
	v, _ := strconv.ParseUint(sp.V4.Count(), 10, 64)
	return v
}

func diffSizeV4(a, b ipset.Space) uint64 {
	return countV4(a.Subtract(b))
}

func diffSizeV6(a, b ipset.Space) *big.Int {
	return bigCountV6(a.Subtract(b))
}

// ReadStrictDAT is an independent strict GeoIP protobuf wire reader and envelope checker.
func ReadStrictDAT(path string) (map[string]ipset.Space, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if info.Size() <= 0 || info.Size() > MaxDATBytes {
		return nil, "", fmt.Errorf("%s: DAT byte limit exceeded or empty", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return parseStrictDAT(raw)
}

func parseStrictDAT(raw []byte) (map[string]ipset.Space, string, error) {
	topFields, err := decodeWireFields(raw)
	if err != nil {
		return nil, "", err
	}
	maxRows := map[string]int{"RU": MaxRowsRU, "PRIVATE": MaxRowsPriv}
	result := make(map[string]ipset.Space, 2)
	for _, entry := range topFields {
		if entry.tag != 1 || entry.wire != 2 {
			return nil, "", errors.New("unexpected GeoIPList field")
		}
		fields, err := decodeWireFields(entry.data)
		if err != nil {
			return nil, "", err
		}
		var name string
		var hasName, reverseSeen bool
		var nets []netip.Prefix
		for _, f := range fields {
			switch {
			case f.tag == 1 && f.wire == 2 && !hasName:
				for _, b := range f.data {
					if b > 127 {
						return nil, "", errors.New("non-ASCII GeoIP category name")
					}
				}
				name = string(f.data)
				hasName = true
			case f.tag == 2 && f.wire == 2:
				if len(nets) >= MaxRowsRU {
					return nil, "", errors.New("CIDR count exceeded")
				}
				p, perr := decodeStrictCIDR(f.data)
				if perr != nil {
					return nil, "", perr
				}
				nets = append(nets, p)
			case f.tag == 3 && f.wire == 0 && !reverseSeen && f.num == 0:
				reverseSeen = true
			default:
				return nil, "", errors.New("unexpected, duplicate or inverted GeoIP entry field")
			}
		}
		limit, allowed := maxRows[name]
		if !allowed || len(nets) == 0 || len(nets) > limit {
			return nil, "", errors.New("unexpected category, duplicate category or CIDR count limit")
		}
		if _, dup := result[name]; dup {
			return nil, "", errors.New("unexpected category, duplicate category or CIDR count limit")
		}
		var v4List, v6List []netip.Prefix
		for _, p := range nets {
			if p.Addr().Is4() {
				if name == "RU" && p.Bits() < MinRUPrefix4 {
					return nil, "", fmt.Errorf("RU prefix wider than /%d for IPv4", MinRUPrefix4)
				}
				v4List = append(v4List, p)
			} else {
				if name == "RU" && p.Bits() < MinRUPrefix6 {
					return nil, "", fmt.Errorf("RU prefix wider than /%d for IPv6", MinRUPrefix6)
				}
				v6List = append(v6List, p)
			}
		}
		if err := rejectOverlapsV4(v4List); err != nil {
			return nil, "", err
		}
		if err := rejectOverlapsV6(v6List); err != nil {
			return nil, "", err
		}
		sp, err := ipset.FromPrefixes(nets)
		if err != nil {
			return nil, "", err
		}
		if name == "RU" {
			c4 := countV4(sp)
			if c4 == 0 || c4 > MaxRUAddrs4 {
				return nil, "", errors.New("RU IPv4 address limit exceeded or empty")
			}
			c6 := bigCountV6(sp)
			if c6.Sign() <= 0 || c6.Cmp(maxRUAddrs6) > 0 {
				return nil, "", errors.New("RU IPv6 address limit exceeded or empty")
			}
		}
		result[name] = sp
	}
	if len(result) != 2 {
		return nil, "", errors.New("expected exactly RU and PRIVATE")
	}
	ov := result["RU"].Intersect(result["PRIVATE"])
	if !ov.IsEmpty() {
		return nil, "", errors.New("RU overlaps PRIVATE")
	}
	sum := sha256.Sum256(raw)
	return result, hex.EncodeToString(sum[:]), nil
}

func rejectOverlapsV4(list []netip.Prefix) error {
	type rng struct{ lo, hi uint32 }
	ranges := make([]rng, 0, len(list))
	for _, p := range list {
		a4 := p.Addr().As4()
		lo := uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
		mask := uint32(0xffffffff) << (32 - p.Bits())
		if p.Bits() == 0 {
			mask = 0
		}
		ranges = append(ranges, rng{lo, lo | ^mask})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].lo != ranges[j].lo {
			return ranges[i].lo < ranges[j].lo
		}
		return ranges[i].hi < ranges[j].hi
	})
	for i := 1; i < len(ranges); i++ {
		if ranges[i].lo <= ranges[i-1].hi {
			return errors.New("overlapping or duplicate CIDR rows")
		}
	}
	return nil
}

func rejectOverlapsV6(list []netip.Prefix) error {
	type rng struct {
		lo, hi ipset.Uint128
	}
	ranges := make([]rng, 0, len(list))
	for _, p := range list {
		lo, _ := ipset.Uint128FromAddr(p.Addr())
		hi := lo.BlockEnd(128 - p.Bits())
		ranges = append(ranges, rng{lo, hi})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if c := ranges[i].lo.Cmp(ranges[j].lo); c != 0 {
			return c < 0
		}
		return ranges[i].hi.Cmp(ranges[j].hi) < 0
	})
	for i := 1; i < len(ranges); i++ {
		if ranges[i].lo.Cmp(ranges[i-1].hi) <= 0 {
			return errors.New("overlapping or duplicate CIDR rows")
		}
	}
	return nil
}

// PubBoundsReport is the JSON output of ValidatePublicationBounds.
type PubBoundsReport struct {
	CandidateSHA256 string                    `json:"candidate_sha256"`
	PrivateChanged  bool                      `json:"private_changed"`
	Delta           map[string]PubBoundsDelta `json:"delta"`
	NeedsReview     bool                      `json:"needs_review"`
}

// PubBoundsDelta describes per-family address and CIDR count deltas.
type PubBoundsDelta struct {
	Before      json.Number `json:"before"`
	After       json.Number `json:"after"`
	Added       json.Number `json:"added"`
	Removed     json.Number `json:"removed"`
	Limit       json.Number `json:"limit"`
	CIDRsBefore int         `json:"cidrs_before,omitempty"`
	CIDRsAfter  int         `json:"cidrs_after,omitempty"`
	CIDRsDelta  int         `json:"cidrs_delta,omitempty"`
	CIDRsLimit  int         `json:"cidrs_limit,omitempty"`
}

func cidrCountDelta(before, after, relativeBP, floor int) (PubBoundsDelta, bool) {
	limit := before * relativeBP / 10_000
	if limit < floor {
		limit = floor
	}
	delta := after - before
	return PubBoundsDelta{CIDRsBefore: before, CIDRsAfter: after, CIDRsDelta: delta, CIDRsLimit: limit},
		before > 0 && (delta > limit || delta < -limit)
}

// ValidatePublicationBounds enforces absolute and relative bounds against a reference DAT.
func ValidatePublicationBounds(candidatePath, referencePath, reviewedSHA string, enforceDelta bool, stdout io.Writer) (*PubBoundsReport, error) {
	ctx := newPrePublishContext()
	ctx.loadDAT(candidatePath)
	ctx.loadDAT(referencePath)
	return validatePublicationBounds(ctx, candidatePath, referencePath, reviewedSHA, enforceDelta, stdout)
}

func validatePublicationBounds(ctx *PrePublishContext, candidatePath, referencePath, reviewedSHA string, enforceDelta bool, stdout io.Writer) (*PubBoundsReport, error) {
	old, err := ctx.dat(referencePath)
	if err != nil {
		return nil, err
	}
	candidate, err := ctx.dat(candidatePath)
	if err != nil {
		return nil, err
	}
	oldCats, newCats, sha := old.categories, candidate.categories, candidate.sha
	b4, a4 := countV4(oldCats["RU"]), countV4(newCats["RU"])
	add4, rem4 := diffSizeV4(newCats["RU"], oldCats["RU"]), diffSizeV4(oldCats["RU"], newCats["RU"])
	lim4 := (b4 * RelBP4) / 10_000
	if lim4 < Floor4 {
		lim4 = Floor4
	}
	b6, a6 := bigCountV6(oldCats["RU"]), bigCountV6(newCats["RU"])
	add6, rem6 := diffSizeV6(newCats["RU"], oldCats["RU"]), diffSizeV6(oldCats["RU"], newCats["RU"])
	lim6 := new(big.Int).Div(new(big.Int).Mul(b6, big.NewInt(RelBP6)), big.NewInt(10_000))
	if lim6.Cmp(floor6) < 0 {
		lim6 = new(big.Int).Set(floor6)
	}
	cidr4, exceededCIDR4 := cidrCountDelta(len(oldCats["RU"].V4.ToCIDRs()), len(newCats["RU"].V4.ToCIDRs()), RelCIDRBP4, FloorCIDR4)
	cidr6, exceededCIDR6 := cidrCountDelta(len(oldCats["RU"].V6.ToCIDRs()), len(newCats["RU"].V6.ToCIDRs()), RelCIDRBP6, FloorCIDR6)
	pe, pm := oldCats["PRIVATE"].Diff(newCats["PRIVATE"])
	privChanged := !pe.IsEmpty() || !pm.IsEmpty()
	exceeded := privChanged || add4 > lim4 || rem4 > lim4 || add6.Cmp(lim6) > 0 || rem6.Cmp(lim6) > 0 || exceededCIDR4 || exceededCIDR6

	rep := &PubBoundsReport{
		CandidateSHA256: sha,
		PrivateChanged:  privChanged,
		NeedsReview:     exceeded,
		Delta: map[string]PubBoundsDelta{
			"4": {
				CIDRsBefore: cidr4.CIDRsBefore,
				CIDRsAfter:  cidr4.CIDRsAfter,
				CIDRsDelta:  cidr4.CIDRsDelta,
				CIDRsLimit:  cidr4.CIDRsLimit,
				Before:      json.Number(fmt.Sprintf("%d", b4)),
				After:       json.Number(fmt.Sprintf("%d", a4)),
				Added:       json.Number(fmt.Sprintf("%d", add4)),
				Removed:     json.Number(fmt.Sprintf("%d", rem4)),
				Limit:       json.Number(fmt.Sprintf("%d", lim4)),
			},
			"6": {
				CIDRsBefore: cidr6.CIDRsBefore,
				CIDRsAfter:  cidr6.CIDRsAfter,
				CIDRsDelta:  cidr6.CIDRsDelta,
				CIDRsLimit:  cidr6.CIDRsLimit,
				Before:      json.Number(b6.String()),
				After:       json.Number(a6.String()),
				Added:       json.Number(add6.String()),
				Removed:     json.Number(rem6.String()),
				Limit:       json.Number(lim6.String()),
			},
		},
	}
	if stdout != nil {
		b, _ := json.Marshal(rep)
		_, _ = stdout.Write(append(b, '\n'))
	}
	if exceeded && reviewedSHA != sha && enforceDelta {
		return rep, errors.New("publication delta exceeds bounds; review and explicitly dispatch with the exact candidate SHA-256")
	}
	return rep, nil
}

// ValidateTelegram checks official Telegram CIDRs and verifies RU DAT is completely disjoint.
func ValidateTelegram(geoipPath, officialFeedPath string) (int, error) {
	if geoipPath == "" && officialFeedPath == "" {
		return 0, errors.New("provide --geoip, --official-feed, or both")
	}
	feedPath := officialFeedPath
	if feedPath == "" {
		feedPath = ".github/data/v41-telegram-official-cidrs.txt"
	}
	ctx := newPrePublishContext()
	ctx.loadTelegram(feedPath)
	if geoipPath != "" {
		ctx.loadDAT(geoipPath)
	}
	return validateTelegram(ctx, geoipPath, feedPath)
}

func validateTelegram(ctx *PrePublishContext, geoipPath, feedPath string) (int, error) {
	prefixes, err := ctx.readTelegram(feedPath)
	if err != nil {
		return 0, err
	}
	if geoipPath != "" {
		dat, err := ctx.dat(geoipPath)
		if err != nil {
			return 0, err
		}
		ru := dat.categories["RU"]
		for _, p := range prefixes {
			sp, _ := ipset.FromPrefixes([]netip.Prefix{p})
			ov := sp.Intersect(ru)
			if !ov.IsEmpty() {
				var sz string
				if p.Addr().Is4() {
					sz = fmt.Sprintf("%d", countV4(ov))
				} else {
					sz = bigCountV6(ov).String()
				}
				return 0, fmt.Errorf("RU intersects official Telegram prefix %s: %s address(es)", p, sz)
			}
		}
	}
	return len(prefixes), nil
}
