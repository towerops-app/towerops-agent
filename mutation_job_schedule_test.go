package main

import "testing"

func TestMutationImmediateChangeBoundary(t *testing.T) {
	if !shouldRunImmediate(5, 100) {
		t.Fatal("change count exactly at the immediate slot budget was delayed")
	}
	if shouldRunImmediate(6, 100) {
		t.Fatal("fleet-wide change above the immediate slot budget ran immediately")
	}
	if shouldRunImmediate(0, 100) {
		t.Fatal("zero changes ran immediately")
	}
	if !shouldRunImmediate(1, 1) {
		t.Fatal("single change in a tiny inventory was delayed")
	}
}
