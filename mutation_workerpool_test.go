package main

import (
	"context"
	"strings"
	"testing"
)

func TestMutationWorkerPoolRejectionAccounting(t *testing.T) {
	pool := newWorkerPool(1)
	defer pool.stop()
	block := make(chan struct{})
	started := make(chan struct{})
	if !pool.submitMode(context.Background(), func() {
		close(started)
		<-block
	}, false) {
		t.Fatal("initial blocking task was refused")
	}
	<-started
	for i := 0; i < cap(pool.tasks); i++ {
		if !pool.submitMode(context.Background(), func() {}, false) {
			t.Fatalf("queue fill task %d was refused", i)
		}
	}
	if pool.submitMode(context.Background(), func() {}, false) {
		t.Fatal("full one-shot queue accepted another task")
	}
	if got := pool.stats().Busy; got != int64(cap(pool.tasks)+1) {
		t.Fatalf("busy after full-queue rejection = %d, want %d", got, cap(pool.tasks)+1)
	}
	close(block)
}

func TestMutationWorkerPoolPausedRecurringReleasesLane(t *testing.T) {
	pool := newWorkerPool(1)
	defer pool.stop()
	pool.pause()
	if pool.submitMode(context.Background(), func() {}, true) {
		t.Fatal("paused pool accepted recurring work")
	}
	stats := pool.stats()
	if stats.RecurringInFlight != 0 || stats.Busy != 0 {
		t.Fatalf("paused recurring admission left in-flight/busy = %d/%d, want zero", stats.RecurringInFlight, stats.Busy)
	}
}

func TestMutationWorkerPoolPanicOnlyLogsActualPanic(t *testing.T) {
	logs := captureMutationTestLog(t)
	pool := newWorkerPool(1)
	defer pool.stop()
	runTask := func(fn func()) {
		done := make(chan struct{})
		if !pool.submitMode(context.Background(), func() { fn(); close(done) }, false) {
			t.Fatal("task was refused")
		}
		<-done
	}
	runTask(func() {})
	runTask(func() {})
	if strings.Contains(logs.String(), "worker panic recovered") {
		t.Fatalf("normal task logged a panic: %q", logs.String())
	}
	if !pool.submitMode(context.Background(), func() { panic("mutation panic") }, false) {
		t.Fatal("panic task was refused")
	}
	runTask(func() {})
	if !strings.Contains(logs.String(), "worker panic recovered") {
		t.Fatal("actual worker panic was not logged")
	}
}

func TestMutationWorkerPoolResizeExactBoundary(t *testing.T) {
	pool := newWorkerPool(1)
	defer pool.stop()
	pool.setWorkerLimit(3)
	if got := pool.stats().Workers; got != 3 {
		t.Fatalf("grown worker count = %d, want 3", got)
	}
	pool.setWorkerLimit(3)
	if got := pool.stats().Workers; got != 3 {
		t.Fatalf("same-limit worker count = %d, want exactly 3", got)
	}
	pool.setWorkerLimit(2)
	if got := pool.stats().Workers; got != 2 {
		t.Fatalf("shrunk worker count = %d, want 2", got)
	}
}
