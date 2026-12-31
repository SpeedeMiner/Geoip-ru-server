package policy

import "testing"

func TestLOORejectsUnreadableSnapshot(t *testing.T) {
	_, err := RunSourceLOO(LOOOptions{SnapshotPath: "snapshot.json"})
	if err == nil {
		t.Fatal("LOO accepted an unreadable snapshot")
	}
}
