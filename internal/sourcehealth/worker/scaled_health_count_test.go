package worker

import "testing"

func TestScaledHealthCountAboveInvalid(t *testing.T) {
	for _, tc := range []struct{ value, baseline string }{{"", "1"}, {"invalid", "1"}, {"1", ""}, {"1", "invalid"}} {
		if scaledHealthCountAbove(tc.value, 2, tc.baseline) {
			t.Errorf("invalid counts accepted: %+v", tc)
		}
	}
	if !scaledHealthCountAbove("2", 2, "3") || scaledHealthCountAbove("1", 2, "3") {
		t.Fatal("incorrect comparison")
	}
}
