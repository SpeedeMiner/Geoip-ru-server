package worker

import (
	"math/rand"
	"reflect"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestMergeIntervalsMatchesIPSet(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for iteration := 0; iteration < 300; iteration++ {
		var input intervalSet
		for n := rng.Intn(100); n > 0; n-- {
			start := address128{Hi: uint64(rng.Intn(3)), Lo: uint64(rng.Intn(200))}
			end := address128{Hi: start.Hi, Lo: start.Lo + uint64(rng.Intn(12))}
			input = append(input, addressInterval{first: start, last: end})
		}
		if iteration%3 == 0 {
			input = append(input, addressInterval{first: address128{Hi: ^uint64(0), Lo: ^uint64(0)}, last: address128{Hi: ^uint64(0), Lo: ^uint64(0)}})
		}
		original := append(intervalSet(nil), input...)
		want, err := ipset.FromRanges128(toRanges128(input))
		if err != nil {
			t.Fatal(err)
		}
		got := mergeIntervals(input)
		if !reflect.DeepEqual(got, fromSet128(want)) {
			t.Fatalf("iteration %d: got %v, want %v", iteration, got, fromSet128(want))
		}
		if !reflect.DeepEqual(input, original) {
			t.Fatalf("iteration %d: input mutated", iteration)
		}
		for i := 0; i < 20; i++ {
			key := address128{Hi: uint64(rng.Intn(4)), Lo: uint64(rng.Intn(220))}
			if got.contains(key) != want.Contains(key) {
				t.Fatalf("iteration %d: membership mismatch for %v", iteration, key)
			}
		}
	}
	invalid := intervalSet{{first: address128{Lo: 2}, last: address128{Lo: 1}}}
	if got := mergeIntervals(invalid); got != nil {
		t.Fatalf("invalid input: %v", got)
	}
}
