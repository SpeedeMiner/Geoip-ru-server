package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Overlay audit masks contain normalized inclusive ranges. Keeping them as
// ranges avoids reconstructing networks between the policy and audit steps.
func parseOverlayAddress(token string) (address128, error) {
	if len(token) > 16 {
		i := len(token) - 16
		hi, err := strconv.ParseUint(token[:i], 16, 64)
		if err != nil {
			return address128{}, err
		}
		lo, err := strconv.ParseUint(token[i:], 16, 64)
		return address128{hi, lo}, err
	}
	lo, err := strconv.ParseUint(token, 16, 64)
	return address128{lo: lo}, err
}

func readOverlayRanges(input io.Reader) ([2][5]intervalSet, error) {
	var masks [2][5]intervalSet
	scan := bufio.NewScanner(input)
	for scan.Scan() {
		fields := strings.Split(scan.Text(), "\t")
		if len(fields) != 4 {
			return masks, fmt.Errorf("invalid overlay range row")
		}
		family, familyErr := strconv.Atoi(fields[0])
		group, groupErr := strconv.Atoi(fields[1])
		lo, loErr := parseOverlayAddress(fields[2])
		hi, hiErr := parseOverlayAddress(fields[3])
		if familyErr != nil || family < 0 || family >= len(masks) ||
			groupErr != nil || group < 0 || group >= len(masks[family]) ||
			loErr != nil || hiErr != nil || hi.less(lo) ||
			family == 0 && (hi.hi != 0 || hi.lo > 0xffffffff) {
			return masks, fmt.Errorf("invalid overlay range")
		}
		set := masks[family][group]
		if len(set) > 0 && !set[len(set)-1].last.less(lo) {
			return masks, fmt.Errorf("overlapping or unsorted overlay ranges")
		}
		masks[family][group] = append(set, addressInterval{lo, hi})
	}
	return masks, scan.Err()
}

type overlayImpact struct {
	direct, approved, core, shared, eligible, eligibleShared intervalSet
}

func overlayBlockImpact(ranges, queries io.Reader, output io.Writer) error {
	masks, err := readOverlayRanges(ranges)
	if err != nil {
		return err
	}
	var indexes [2]overlayImpact
	for i, groups := range masks {
		direct, blocked, core, shared, protected := groups[0], groups[1], groups[2], groups[3], groups[4]
		eligible := direct.subtract(blocked)
		indexes[i] = overlayImpact{direct, direct.intersect(blocked), direct.intersect(core),
			direct.intersect(shared), eligible, eligible.subtract(protected)}
	}
	scan := bufio.NewScanner(queries)
	out := bufio.NewWriter(output)
	for scan.Scan() {
		policy, cidr, ok := strings.Cut(scan.Text(), "\t")
		prefix, err := netip.ParsePrefix(cidr)
		if !ok || err != nil || prefix != prefix.Masked() || (policy != "0" && policy != "1") {
			return fmt.Errorf("invalid overlay impact query")
		}
		index := indexes[0]
		if prefix.Addr().Is6() {
			index = indexes[1]
		}
		query := prefixInterval(prefix)
		core, shared, potential := "0", "0", ""
		if policy == "1" {
			core = index.core.coveredSize(query)
			shared = index.shared.coveredSize(query)
			potential = index.eligibleShared.coveredSize(query)
		} else {
			potential = index.eligible.coveredSize(query)
		}
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\n",
			index.direct.coveredSize(query), index.approved.coveredSize(query), core, shared, potential)
	}
	if err := scan.Err(); err != nil {
		return err
	}
	return out.Flush()
}

func runOverlayImpactCLI(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("overlay-block-impact requires a mask file")
	}
	ranges, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer ranges.Close()
	return overlayBlockImpact(ranges, os.Stdin, os.Stdout)
}
