// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package loadtest

import (
	"strconv"
	"testing"
)

// TestEnterpriseLeafValues covers issue #158: enterprise string leaves under
// roots 1 and 5 must not be mistaken for sysDescr and sysName.
func TestEnterpriseLeafValues(t *testing.T) {
	m := buildMIB(1, 6)
	want := map[string]string{
		sysDescrOID: "towerops-load-sim",
		sysNameOID:  "sim-7",
	}
	for root := 1; root <= 6; root++ {
		oid := "1.3.6.1.4.1.50000." + strconv.Itoa(root) + ".2"
		want[oid] = "leaf-" + oid
	}
	for oid, value := range want {
		index, ok := m.byOID[oid]
		if !ok {
			t.Fatalf("%s missing from MIB", oid)
		}
		vb := m.value(index, 7)
		if got, _ := vb.value.([]byte); string(got) != value {
			t.Errorf("%s = %q, want %q", oid, got, value)
		}
	}
}
