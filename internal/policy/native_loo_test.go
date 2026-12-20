package policy

import "testing"

func TestNativeLOORejectsSuppliedPreCutoverSnapshot(t *testing.T) {
	_, err := RunSourceLOO(LOOOptions{NativeCore: true, SnapshotPath: "snapshot.json"})
	if err == nil {
		t.Fatal("native LOO accepted a supplied snapshot instead of binding the replay")
	}
}
