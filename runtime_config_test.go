// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"math/big"
	"os"
	"runtime/debug"
	"strconv"
	"testing"
	"time"
)

func TestParseContainerMemoryLimit(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  int64
		ok    bool
	}{
		{name: "v2 unlimited", value: "max\n", ok: false},
		{name: "empty", value: "", ok: false},
		{name: "invalid", value: "lots", ok: false},
		{name: "invalid negative", value: "-1", ok: false},
		{name: "v1 unlimited sentinel", value: "9223372036854771712", ok: false},
		{name: "container budget", value: "536870912\n", want: 536870912, ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseContainerMemoryLimit(tt.value)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("parseContainerMemoryLimit(%q) = (%d, %t), want (%d, %t)", tt.value, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestContainerMemoryLimitNoOverflow(t *testing.T) {
	const maxAccepted = int64(1<<60 - 1)
	if _, ok := parseContainerMemoryLimit(strconv.FormatInt(maxAccepted, 10)); !ok {
		t.Fatalf("parser refused %d", maxAccepted)
	}
	if _, ok := parseContainerMemoryLimit(strconv.FormatInt(maxAccepted+1, 10)); ok {
		t.Fatalf("parser accepted %d", maxAccepted+1)
	}
	tests := []struct {
		limit int64
		want  int64
	}{
		{limit: 1, want: 0},
		{limit: 9, want: 8},
		{limit: 10, want: 9},
		{limit: 11, want: 9},
		{limit: 1000, want: 900},
		{limit: 536870912, want: 483183820},
		{limit: 1024819115206086201, want: 922337203685477580},
		{limit: 1152921504606846975, want: 1037629354146162277},
		{limit: maxAccepted, want: 1037629354146162277},
	}
	for _, tt := range tests {
		got := containerMemoryLimit(tt.limit)
		if got != tt.want {
			t.Fatalf("containerMemoryLimit(%d) = %d, want %d", tt.limit, got, tt.want)
		}
		if got < 0 || got > tt.limit || tt.limit >= 10 && got == 0 {
			t.Fatalf("containerMemoryLimit(%d) = %d outside (0, limit]", tt.limit, got)
		}
		exact := new(big.Int).Mul(big.NewInt(tt.limit), big.NewInt(9))
		exact.Quo(exact, big.NewInt(10))
		if exact.Int64() != got {
			t.Fatalf("containerMemoryLimit(%d) = %d, want exact %s", tt.limit, got, exact)
		}
	}
	// Below MaxInt64/9 the old limit*9/10 formula did not overflow; results
	// must be unchanged there.
	for limit := int64(1); limit <= 1000; limit++ {
		if got, old := containerMemoryLimit(limit), limit*9/10; got != old {
			t.Fatalf("containerMemoryLimit(%d) = %d, old formula %d", limit, got, old)
		}
	}
}

func TestConfigureMemoryLimitUsesFallbackAfterReadError(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	originalReader := readCgroupFile
	t.Cleanup(func() { readCgroupFile = originalReader })
	readCgroupFile = func(path string) ([]byte, error) {
		if path == "/sys/fs/cgroup/memory.max" {
			return nil, os.ErrNotExist
		}
		return []byte("1000\n"), nil
	}
	previousLimit := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(previousLimit) })

	configureMemoryLimit()
	if got := debug.SetMemoryLimit(-1); got != 900 {
		t.Fatalf("memory limit = %d, want 900 from the readable fallback cgroup file", got)
	}
}

func TestEnvDuration(t *testing.T) {
	t.Setenv("TOWEROPS_TEST_GRACE", "2m30s")
	if got := envDuration(time.Minute, "TOWEROPS_TEST_GRACE"); got != 150*time.Second {
		t.Fatalf("envDuration valid = %s, want 2m30s", got)
	}
	t.Setenv("TOWEROPS_TEST_GRACE", "not-a-duration")
	if got := envDuration(time.Minute, "TOWEROPS_TEST_GRACE"); got != time.Minute {
		t.Fatalf("envDuration invalid = %s, want fallback", got)
	}
	t.Setenv("TOWEROPS_TEST_GRACE", "-5m")
	if got := envDuration(time.Minute, "TOWEROPS_TEST_GRACE"); got != time.Minute {
		t.Fatalf("envDuration negative = %s, want fallback", got)
	}
}

func TestAgentRuntimeSettingsDefaults(t *testing.T) {
	settings := agentRuntimeSettings()
	if settings.SNMPDeviceRate != 50 || settings.ResultSpoolBytes != 64<<20 || settings.DisconnectGrace != 15*time.Minute {
		t.Fatalf("default runtime settings = %+v", settings)
	}
}
