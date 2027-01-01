package asn

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func newParallelResearchFixture(t *testing.T, asns []uint32) (string, map[string]any, time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "parallel-progress.json")
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]map[string]any, 0, len(asns))
	for _, asn := range asns {
		rows = append(rows, map[string]any{
			"asn":               asn,
			"organization":      fmt.Sprintf("Fixture AS%d", asn),
			"presumed_group":    "Fixture",
			"discovery_sources": []string{"fixture"},
			"discovery_reasons": []string{"parallel worker test"},
		})
	}
	enqueueResearchCandidates(state, rows, now)
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	return path, state, now
}

func TestRoutingResearchPreservesPublishedLifecycleOnOutage(t *testing.T) {
	path, state, now := newParallelResearchFixture(t, []uint32{64512})
	entry := state["candidates"].(map[string]any)["64512"].(map[string]any)
	entry["lifecycle_status"] = "PUBLISHED"
	entry["dns_research_requested_at"] = now.Add(-time.Minute).Format(time.RFC3339Nano)
	fetch := func(string) (map[string]any, error) { return nil, fmt.Errorf("source unavailable") }
	if _, err := runPersistentASNResearchWithWorkers(context.Background(), path, state, fetch, 1, 1, nil, nil, researchCoverageMasks{}, now); err != nil {
		t.Fatal(err)
	}
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	entry = state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["lifecycle_status"] != "PUBLISHED" || entry["dns_research_completed_at"] != nil || len(entry["dns_research_results"].(map[string]any)) != 1 || researchTime(entry["dns_research_retry_at"]).IsZero() {
		t.Fatalf("unexpected state after outage: %#v", entry)
	}
}

func TestRoutingResearchPreservesActiveBatch(t *testing.T) {
	path, state, now := newParallelResearchFixture(t, []uint32{64512})
	entry := state["candidates"].(map[string]any)["64512"].(map[string]any)
	entry["lifecycle_status"] = "PR_CREATED"
	entry["admission_batch_id"] = "batch-1"
	entry["next_recheck_at"] = "2027-01-01T00:00:00Z"
	entry["dns_research_requested_at"] = now.Add(-time.Minute).Format(time.RFC3339Nano)
	fetch := func(string) (map[string]any, error) { return nil, fmt.Errorf("source unavailable") }
	if _, err := runPersistentASNResearchWithWorkers(context.Background(), path, state, fetch, 1, 1, nil, nil, researchCoverageMasks{}, now); err != nil {
		t.Fatal(err)
	}
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	entry = state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["lifecycle_status"] != "PR_CREATED" || entry["admission_batch_id"] != "batch-1" || entry["next_recheck_at"] != "2027-01-01T00:00:00Z" {
		t.Fatalf("active batch changed during advisory research: %#v", entry)
	}
}

func parallelResearchASNFromEndpoint(endpoint string) (uint32, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return 0, err
	}
	var raw string
	switch u.Hostname() {
	case "stat.ripe.net":
		raw = strings.TrimPrefix(u.Query().Get("resource"), "AS")
	case "rdap.db.ripe.net":
		raw = strings.TrimPrefix(u.Path, "/autnum/")
	case "www.peeringdb.com":
		raw = u.Query().Get("asn")
	default:
		return 0, fmt.Errorf("unknown research endpoint host %q", u.Hostname())
	}
	value, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || value == 0 {
		return 0, fmt.Errorf("cannot extract ASN from %q", endpoint)
	}
	return uint32(value), nil
}

func waitForParallelResearchCheckpoint(t *testing.T, path string, processed int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		state, err := loadResearchProgress(path)
		if err == nil {
			meta, _ := state["research_cursor_meta"].(map[string]any)
			count, _ := researchCounter(meta["processed_count"])
			if count >= processed {
				return state
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("checkpoint did not reach processed_count=%d", processed)
	return nil
}

type parallelResearchRunResult struct {
	report map[string]any
	err    error
}

func waitForParallelResearchRun(t *testing.T, result <-chan parallelResearchRunResult) (map[string]any, error) {
	t.Helper()
	select {
	case got := <-result:
		return got.report, got.err
	case <-time.After(5 * time.Second):
		t.Fatal("parallel ASN research did not finish")
		return nil, nil
	}
}

func parallelResearchCounter(t *testing.T, value any) int {
	t.Helper()
	got, err := researchCounter(value)
	if err != nil {
		t.Fatalf("invalid saved research counter %v: %v", value, err)
	}
	return got
}

func TestPersistentASNResearchParallelOutOfOrderAndMandatoryFailure(t *testing.T) {
	path, state, now := newParallelResearchFixture(t, []uint32{64512, 64513, 64514})
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	completed := make(chan uint32, 3)
	var firstOnce sync.Once
	var mu sync.Mutex
	calls := map[uint32]int{}

	fetch := func(endpoint string) (map[string]any, error) {
		asn, err := parallelResearchASNFromEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		if asn == 64512 {
			firstOnce.Do(func() {
				close(firstStarted)
				<-releaseFirst
			})
		}
		mu.Lock()
		calls[asn]++
		count := calls[asn]
		mu.Unlock()
		if count == 6 { // The all-offline research fixture makes six source calls per ASN.
			completed <- asn
		}
		return nil, fmt.Errorf("fixture source unavailable")
	}

	resultCh := make(chan parallelResearchRunResult, 1)
	go func() {
		report, err := runPersistentASNResearchWithWorkers(
			context.Background(), path, state, fetch, 3, 3, nil, nil, researchCoverageMasks{}, now,
		)
		resultCh <- parallelResearchRunResult{report: report, err: err}
	}()

	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("first queue item did not start")
	}
	finishedLater := map[uint32]bool{}
	for len(finishedLater) != 2 {
		select {
		case asn := <-completed:
			if asn == 64512 {
				t.Fatal("delayed first queue item unexpectedly completed first")
			}
			finishedLater[asn] = true
		case <-time.After(5 * time.Second):
			t.Fatal("later queue items did not finish while the first was blocked")
		}
	}

	// Later evidence is complete, but it must remain speculative until index 0
	// is available. No lifecycle fields or cursor checkpoint may advance.
	beforeRelease, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := researchCounter(beforeRelease["research_cursor"]); got != 0 {
		t.Fatalf("cursor advanced before ordered prefix completed: %d", got)
	}
	for _, asn := range []string{"64512", "64513", "64514"} {
		entry := beforeRelease["candidates"].(map[string]any)[asn].(map[string]any)
		if entry["lifecycle_status"] != "NEW" || entry["research_evidence"] != nil || entry["decision_record"] != nil {
			t.Fatalf("speculative result for AS%s was persisted early: %+v", asn, entry)
		}
	}
	close(releaseFirst)

	got, err := waitForParallelResearchRun(t, resultCh)
	if err != nil {
		t.Fatal(err)
	}
	rows := got["candidates"].([]map[string]any)
	wantOrder := []uint32{64512, 64513, 64514}
	if len(rows) != len(wantOrder) {
		t.Fatalf("returned %d rows, want %d: %+v", len(rows), len(wantOrder), rows)
	}
	for i, want := range wantOrder {
		if rows[i]["asn"] != want {
			t.Fatalf("result order[%d] = %v, want AS%d", i, rows[i]["asn"], want)
		}
		evidence := rows[i]["research_evidence"].(map[string]any)
		mandatory, _ := evidence["mandatory_source_errors"].([]string)
		if len(mandatory) < 3 || rows[i]["lifecycle_status"] != "SOURCE_UNAVAILABLE" || rows[i]["automatic_admission"] != false {
			t.Fatalf("mandatory source failure was not committed for AS%d: %+v", want, rows[i])
		}
	}
	if got["status"] != "PARTIAL_SOURCE_UNAVAILABLE" || got["mandatory_source_unavailable"] != 3 {
		t.Fatalf("unexpected source-failure summary: %+v", got)
	}
	persisted, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	meta := persisted["research_cursor_meta"].(map[string]any)
	if meta["anchor_id"] != "AS64512" || parallelResearchCounter(t, meta["cycle_generation"]) != 1 ||
		parallelResearchCounter(t, meta["processed_count"]) != 3 || parallelResearchCounter(t, persisted["research_cursor"]) != 0 {
		t.Fatalf("ordered completion checkpoint is incorrect: %+v", meta)
	}
}

func TestPersistentASNResearchParallelCancellationPreservesCommittedPrefix(t *testing.T) {
	path, state, now := newParallelResearchFixture(t, []uint32{64520, 64521})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	secondStarted := make(chan struct{})
	var secondOnce sync.Once
	fetch := func(endpoint string) (map[string]any, error) {
		asn, err := parallelResearchASNFromEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		if asn == 64521 {
			secondOnce.Do(func() {
				close(secondStarted)
				<-ctx.Done()
			})
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("fixture source unavailable")
	}

	resultCh := make(chan parallelResearchRunResult, 1)
	go func() {
		report, err := runPersistentASNResearchWithWorkers(
			ctx, path, state, fetch, 2, 2, nil, nil, researchCoverageMasks{}, now,
		)
		resultCh <- parallelResearchRunResult{report: report, err: err}
	}()

	select {
	case <-secondStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("second queue item did not start")
	}
	checkpoint := waitForParallelResearchCheckpoint(t, path, 1)
	meta := checkpoint["research_cursor_meta"].(map[string]any)
	if meta["anchor_id"] != "AS64521" || parallelResearchCounter(t, meta["processed_count"]) != 1 ||
		parallelResearchCounter(t, checkpoint["research_cursor"]) != 1 {
		t.Fatalf("first ordered commit did not point at the second candidate: %+v", meta)
	}
	// Cancel only after the first result is durably committed, making this
	// deterministic while exercising the same interrupted-worker path as a deadline.
	cancel()
	<-ctx.Done()

	got, err := waitForParallelResearchRun(t, resultCh)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled {
		t.Fatalf("test context ended for unexpected reason: %v", ctx.Err())
	}
	if got["status"] != "PARTIAL_BUDGET" || got["collected"] != 1 {
		t.Fatalf("unexpected cancellation report: %+v", got)
	}
	rows := got["candidates"].([]map[string]any)
	if len(rows) != 1 || rows[0]["asn"] != uint32(64520) {
		t.Fatalf("returned rows include an uncommitted speculative item: %+v", rows)
	}

	persisted, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	entries := persisted["candidates"].(map[string]any)
	first := entries["64520"].(map[string]any)
	second := entries["64521"].(map[string]any)
	if first["lifecycle_status"] != "SOURCE_UNAVAILABLE" || first["decision_record"] == nil {
		t.Fatalf("committed prefix decision was not persisted: %+v", first)
	}
	if second["lifecycle_status"] != "NEW" || second["research_evidence"] != nil || second["decision_record"] != nil {
		t.Fatalf("uncommitted speculative item leaked into progress: %+v", second)
	}
	meta = persisted["research_cursor_meta"].(map[string]any)
	if meta["anchor_id"] != "AS64521" || parallelResearchCounter(t, meta["processed_count"]) != 1 ||
		parallelResearchCounter(t, meta["cycle_generation"]) != 0 || parallelResearchCounter(t, persisted["research_cursor"]) != 1 {
		t.Fatalf("cancellation did not preserve the last committed checkpoint: %+v", meta)
	}
	queue, start := researchQueue(persisted, now)
	if len(queue) != 1 || queue[start] != 64521 {
		t.Fatalf("interrupted item is not next in the resumed queue: %v start=%d", queue, start)
	}
}

func TestPersistentASNResearchParallelCursorWrapAndDeterministicOrder(t *testing.T) {
	for _, insertionOrder := range [][]uint32{
		{64530, 64531, 64532},
		{64532, 64530, 64531},
		{64531, 64532, 64530},
	} {
		t.Run(fmt.Sprint(insertionOrder), func(t *testing.T) {
			path, state, now := newParallelResearchFixture(t, insertionOrder)
			state["research_cursor"] = 2
			state["research_cursor_meta"] = map[string]any{
				"anchor_id":        "AS64532",
				"cycle_generation": 7,
				"processed_count":  21,
			}
			if err := saveResearchProgress(path, state, now); err != nil {
				t.Fatal(err)
			}
			fetch := func(string) (map[string]any, error) {
				return nil, fmt.Errorf("fixture source unavailable")
			}
			got, err := runPersistentASNResearchWithWorkers(
				context.Background(), path, state, fetch, 3, 3, nil, nil, researchCoverageMasks{}, now,
			)
			if err != nil {
				t.Fatal(err)
			}
			rows := got["candidates"].([]map[string]any)
			want := []uint32{64532, 64530, 64531}
			if len(rows) != len(want) {
				t.Fatalf("returned %d rows, want %d", len(rows), len(want))
			}
			for i, asn := range want {
				if rows[i]["asn"] != asn {
					t.Fatalf("rotated result[%d] = %v, want AS%d", i, rows[i]["asn"], asn)
				}
			}
			persisted, err := loadResearchProgress(path)
			if err != nil {
				t.Fatal(err)
			}
			meta := persisted["research_cursor_meta"].(map[string]any)
			if parallelResearchCounter(t, persisted["research_cursor"]) != 0 || parallelResearchCounter(t, meta["index"]) != 0 ||
				meta["anchor_id"] != "AS64532" || parallelResearchCounter(t, meta["cycle_generation"]) != 8 ||
				parallelResearchCounter(t, meta["processed_count"]) != 24 || parallelResearchCounter(t, meta["total_units"]) != 3 {
				t.Fatalf("cursor wrap metadata is incorrect: %+v", meta)
			}
		})
	}
}
