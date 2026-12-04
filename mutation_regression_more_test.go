package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
)

func TestMutationSnmpOIDOrderingAndArcParsing(t *testing.T) {
	if !snmpOIDLess(".1.3.6.1.2", ".1.3.6.1.10") {
		t.Fatal("numeric OID arcs must sort numerically, not lexically")
	}
	if snmpOIDLess(".1.3.6.1.10", ".1.3.6.1.2") {
		t.Fatal("larger numeric arc sorted before smaller arc")
	}
	if !snmpOIDLess(".1.3.6.1.2", ".1.3.6.1.2.1") {
		t.Fatal("OID prefix must sort before its child")
	}
	if snmpOIDLess(".1.3.6.1.2.1", ".1.3.6.1.2") {
		t.Fatal("OID child sorted before its prefix")
	}
	if snmpOIDLess(".1.3.6.1.2", ".1.3.6.1.2") {
		t.Fatal("equal OIDs are not strictly ordered")
	}
	if !snmpOIDLess(".1.3.6.1.x", ".1.3.6.1.y") {
		t.Fatal("malformed arcs must retain deterministic lexical ordering")
	}
	if snmpOIDLess(".x.10", ".x.2") {
		t.Fatal("equal malformed arcs must not be treated as strictly ordered")
	}

	for _, arc := range []string{"0", "9", "18446744073709551615"} {
		if _, ok := parseOIDArc(arc); !ok {
			t.Fatalf("parseOIDArc(%q) rejected a valid arc", arc)
		}
	}
	for _, arc := range []string{"", "x", "18446744073709551616", "100000000000000000000"} {
		if _, ok := parseOIDArc(arc); ok {
			t.Fatalf("parseOIDArc(%q) accepted an invalid or overflowing arc", arc)
		}
	}

	arc, next := nextOIDArc(".1.30.400", 3)
	if arc != "30" || next != 6 {
		t.Fatalf("nextOIDArc middle = %q,%d, want 30,6", arc, next)
	}
	arc, next = nextOIDArc("1.30", 4)
	if arc != "" || next != 4 {
		t.Fatalf("nextOIDArc at end = %q,%d, want empty,4", arc, next)
	}
	arc, next = nextOIDArc("1.30", 5)
	if arc != "" || next != 5 {
		t.Fatalf("nextOIDArc beyond end = %q,%d, want empty,5", arc, next)
	}
}

func TestMutationSnmpStringTruncationAndHexFormat(t *testing.T) {
	if got := truncateBytes("abcdef", 6); got != "abcdef" {
		t.Fatalf("exact-size truncateBytes = %q", got)
	}
	if got := truncateBytes("abcdef", 5); got != "abcde" {
		t.Fatalf("byte truncateBytes = %q", got)
	}
	if got := truncateBytes("ab€cd", 4); got != "ab" {
		t.Fatalf("UTF-8 truncateBytes = %q, want no split rune", got)
	}
	if got := formatHex([]byte{0x00, 0xaf, 0x10}); got != "00:af:10" {
		t.Fatalf("formatHex = %q", got)
	}
	if got := formatHex(nil); got != "" {
		t.Fatalf("formatHex(nil) = %q", got)
	}
}

func TestMutationSnmpEncodedSizeHelpers(t *testing.T) {
	if got := repeatedStringSize("abc"); got != 5 {
		t.Fatalf("repeatedStringSize(abc) = %d, want 5", got)
	}
	long := strings.Repeat("x", 128)
	if got := repeatedStringSize(long); got != 131 {
		t.Fatalf("repeatedStringSize(128 bytes) = %d, want 131", got)
	}
	if got := oidEntrySize("a", "b"); got != 8 {
		t.Fatalf("oidEntrySize small = %d, want 8", got)
	}
	if got := oidEntrySize(strings.Repeat("k", 120), strings.Repeat("v", 120)); got != 247 {
		t.Fatalf("oidEntrySize varint boundary input = %d, want 247", got)
	}
}

func exactSnmpValues(t *testing.T, target int64, keyPrefix string) map[string]string {
	t.Helper()
	for keyLen := 1; keyLen < 200; keyLen++ {
		for valueLen := 0; valueLen < 5000; valueLen++ {
			key := keyPrefix + strings.Repeat("k", keyLen)
			value := strings.Repeat("v", valueLen)
			if oidEntrySize(key, value) == target {
				return map[string]string{key: value}
			}
		}
	}
	t.Fatalf("no key/value pair encodes to exactly %d bytes", target)
	return nil
}

func TestMutationSnmpResultExactBudgetAndWholeBucketBoundaries(t *testing.T) {
	bucket := snmpResultBucket{label: ".1.3.6.1.4.1.99999", values: map[string]string{"x": "y"}, completed: true}
	maxDecoded := int64(8192)*3/4 - maxResultPayloadHeadroom - rootListsReserve([]snmpResultBucket{bucket})
	bucket.values = exactSnmpValues(t, maxDecoded, ".1.3.6.1.4.1.99999.")

	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "exact-budget", MaxResultBytes: 8192}, []snmpResultBucket{bucket}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != 1 {
		t.Fatalf("exactly fitting bucket produced %d frames with %d values", len(frames), len(frames[0].OidValues))
	}
	if len(frames[0].TruncatedRoots) != 0 || len(frames[0].CompletedRoots) != 1 {
		t.Fatalf("exact fit roots truncated=%v completed=%v", frames[0].TruncatedRoots, frames[0].CompletedRoots)
	}

	first := snmpResultBucket{label: ".1.3.6.1.4.1.99998", values: exactSnmpValues(t, maxDecoded/2, ".1.3.6.1.4.1.99998."), completed: true}
	second := snmpResultBucket{label: ".1.3.6.1.4.1.99999", values: exactSnmpValues(t, maxDecoded-maxDecoded/2, ".1.3.6.1.4.1.99999."), completed: true}
	reserve := rootListsReserve([]snmpResultBucket{first, second})
	sharedMax := int64(8192)*3/4 - maxResultPayloadHeadroom - reserve
	if sharedMax != maxDecoded {
		// Use labels of equal length so the reserve is stable, then size the two
		// buckets against the reserve that buildSnmpResultFrames will actually use.
		first.values = exactSnmpValues(t, sharedMax/2, ".1.3.6.1.4.1.99998.")
		second.values = exactSnmpValues(t, sharedMax-sharedMax/2, ".1.3.6.1.4.1.99999.")
	}
	frames = buildSnmpResultFrames(&pb.AgentJob{JobId: "exact-sum", MaxResultBytes: 8192}, []snmpResultBucket{first, second}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != 2 {
		t.Fatalf("two buckets exactly filling a frame produced %d frames with %d values", len(frames), len(frames[0].OidValues))
	}
}

func TestMutationSnmpResultTruncationBoundaries(t *testing.T) {
	job := &pb.AgentJob{JobId: "oversize-get", MaxResultBytes: 4096}
	probe := snmpResultBucket{values: map[string]string{"x": "y"}}
	// 4096 wire bytes reduce below the implementation's 1024-byte floor,
	// so exact-fit construction uses that floor as the observable boundary.
	exact := exactSnmpValues(t, 1024, ".1.")
	for key, value := range exact {
		exact[key] = value + "v"
	}
	frames := buildSnmpResultFrames(job, []snmpResultBucket{probe, {values: exact}}, false)
	if len(frames) != 2 {
		t.Fatalf("small bucket plus oversized GET bucket produced %d frames, want 2", len(frames))
	}
	if len(frames[1].TruncatedRoots) != 1 || frames[1].TruncatedRoots[0] != getBucketTruncatedLabel {
		t.Fatalf("oversized shared GET bucket truncated roots = %v", frames[1].TruncatedRoots)
	}
	if len(frames[1].OidValues) != 0 {
		t.Fatalf("oversized bucket kept %d values after one too many bytes", len(frames[1].OidValues))
	}
}

func TestMutationSnmpResultDefaultBudgetAppliesAtZero(t *testing.T) {
	values := map[string]string{".1.2.3": strings.Repeat("v", 2048)}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "default-budget", MaxResultBytes: 0}, []snmpResultBucket{{values: values}}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != 1 || len(frames[0].TruncatedRoots) != 0 {
		t.Fatalf("zero max_result_bytes did not use the default budget: frames=%d values=%d truncated=%v",
			len(frames), len(frames[0].OidValues), frames[0].TruncatedRoots)
	}
}

func TestMutationSNMPDurationApportionmentUsesExactIntegerArithmetic(t *testing.T) {
	values := make(map[string]string, maxResultOIDValues+1)
	for i := 0; i < maxResultOIDValues+1; i++ {
		values[".1."+strconv.Itoa(i)] = ""
	}
	// 12,530 ns makes the first piece positive only when the remainder is
	// apportioned with exact multiplication and division.
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "split-duration", MaxResultBytes: 1 << 20}, []snmpResultBucket{{
		label: ".1.3.6.1.4.1.99999", values: values, completed: true, duration: 12_530 * time.Nanosecond,
	}}, false)
	if len(frames) != 2 {
		t.Fatalf("entry-cap split produced %d frames, want 2", len(frames))
	}
	if frames[0].DurationMs != 1 {
		t.Fatalf("first split duration = %d ms, want exact apportioned 1 ms", frames[0].DurationMs)
	}
	if frames[1].DurationMs != 1 {
		t.Fatalf("second split duration = %d ms, want positive remainder clamped to 1 ms", frames[1].DurationMs)
	}
}

func TestMutationSnmpResultExactEntryCapStaysInOneFrame(t *testing.T) {
	firstValues := map[string]string{".1.1": ""}
	secondValues := make(map[string]string, maxResultOIDValues-1)
	for i := 0; i < maxResultOIDValues-1; i++ {
		secondValues[".2."+strconv.Itoa(i)] = ""
	}
	frames := buildSnmpResultFrames(&pb.AgentJob{JobId: "exact-entry-cap", MaxResultBytes: 1 << 20}, []snmpResultBucket{
		{label: ".1", values: firstValues, completed: true},
		{label: ".2", values: secondValues, completed: true},
	}, false)
	if len(frames) != 1 || len(frames[0].OidValues) != maxResultOIDValues {
		t.Fatalf("exact entry cap produced %d frames with %d values", len(frames), len(frames[0].OidValues))
	}
}

func TestMutationSnmpResultOversizedEntryFitAndCompletedRoot(t *testing.T) {
	job := &pb.AgentJob{JobId: "oversize-exact-entry", MaxResultBytes: 4096}
	label := ".1.3.6.1.4.1.99999"
	exact := exactSnmpValues(t, 1024, ".1.")
	var exactKey, exactValue string
	for key, value := range exact {
		exactKey, exactValue = key, value
	}
	values := map[string]string{exactKey: exactValue, ".2": "x"}
	frames := buildSnmpResultFrames(job, []snmpResultBucket{{label: label, values: values, completed: true}}, false)
	if len(frames) != 1 {
		t.Fatalf("oversized bucket produced %d frames, want 1", len(frames))
	}
	if len(frames[0].OidValues) != 1 {
		t.Fatalf("exactly fitting oversized entry count = %d, want 1", len(frames[0].OidValues))
	}
	if len(frames[0].CompletedRoots) != 1 || frames[0].CompletedRoots[0] != label {
		t.Fatalf("oversized completed roots = %v", frames[0].CompletedRoots)
	}
	if len(frames[0].TruncatedRoots) != 1 || frames[0].TruncatedRoots[0] != label {
		t.Fatalf("oversized truncated roots = %v", frames[0].TruncatedRoots)
	}
}

func TestMutationSnmpRootListReserveEmptyAndNonEmpty(t *testing.T) {
	empty := rootListsReserve([]snmpResultBucket{{values: map[string]string{"x": "y"}}})
	if empty != repeatedStringSize(getBucketTruncatedLabel) {
		t.Fatalf("empty root reserve = %d, want %d", empty, repeatedStringSize(getBucketTruncatedLabel))
	}
	labeled := rootListsReserve([]snmpResultBucket{{label: ".1.2.3"}})
	if labeled != 2*repeatedStringSize(".1.2.3") {
		t.Fatalf("labeled root reserve = %d, want %d", labeled, 2*repeatedStringSize(".1.2.3"))
	}
}

func TestMutationSNMPGetErrorEmptyAndSeparatorFormatting(t *testing.T) {
	err := snmpGetError(nil, time.Second, errors.New("boom"))
	if err == nil || !strings.Contains(err.Error(), "batch_count=0") || !strings.Contains(err.Error(), "batch=[]") {
		t.Fatalf("empty snmpGetError = %v", err)
	}
	err = snmpGetError([]string{".1.2", ".1.10"}, time.Second, errors.New("boom"))
	if err == nil || !strings.Contains(err.Error(), "batch=[1.2, 1.10]") {
		t.Fatalf("snmpGetError separator formatting = %v", err)
	}
}

func TestMutationParseContainerMemoryLimitBoundaries(t *testing.T) {
	for value, want := range map[string]int64{"1": 1, "1024": 1024, "1152921504606846975": 1<<60 - 1} {
		got, ok := parseContainerMemoryLimit(value)
		if !ok || got != want {
			t.Fatalf("parseContainerMemoryLimit(%q) = %d,%v, want %d,true", value, got, ok, want)
		}
	}
	for _, value := range []string{"", "max", "0", "-1", "1152921504606846976", "junk"} {
		if got, ok := parseContainerMemoryLimit(value); ok || got != 0 {
			t.Fatalf("parseContainerMemoryLimit(%q) = %d,%v, want 0,false", value, got, ok)
		}
	}
}

func TestMutationEnvDurationZeroValidNegativeInvalid(t *testing.T) {
	t.Setenv("MUTATION_DURATION", "0s")
	if got := envDuration(time.Minute, "MUTATION_DURATION"); got != 0 {
		t.Fatalf("zero duration = %v, want zero rather than fallback", got)
	}
	t.Setenv("MUTATION_DURATION", "-1s")
	if got := envDuration(time.Minute, "MUTATION_DURATION"); got != time.Minute {
		t.Fatalf("negative duration = %v, want fallback", got)
	}
}

func TestMutationWriterSupportsColorAndHandlerAttrs(t *testing.T) {
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("opening null device: %v", err)
	}
	defer func() { _ = devNull.Close() }()
	if !writerSupportsColor(devNull) {
		t.Fatal("character device must support color")
	}
	regular, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = regular.Close() }()
	if writerSupportsColor(regular) {
		t.Fatal("regular file must not support color")
	}

	base := &colorHandler{attrs: []colorHandlerAttr{{attr: slog.String("first", "1")}}}
	derived := base.WithAttrs([]slog.Attr{slog.String("second", "2")}).(*colorHandler)
	if len(derived.attrs) != 2 || derived.attrs[0].attr.Key != "first" || derived.attrs[1].attr.Key != "second" {
		t.Fatalf("WithAttrs attrs = %#v", derived.attrs)
	}
}

func TestMutationInstallPoolLoadSnapshotHookNilClearsHook(t *testing.T) {
	old := poolLoadSnapshotHook.Load()
	t.Cleanup(func() { poolLoadSnapshotHook.Store(old) })
	installPoolLoadSnapshotHook(nil)
	if poolLoadSnapshotHook.Load() != nil {
		t.Fatal("nil pools must clear the pool load snapshot hook")
	}
}

func TestMutationExecutePingJobFailureAndFirstReply(t *testing.T) {
	oldPing := doPing
	t.Cleanup(func() { doPing = oldPing })

	out := newResultQueue(1 << 20)
	doPing = func(context.Context, string, int) (float64, error) { return 0, errors.New("no reply") }
	executePingJob(context.Background(), &pb.AgentJob{JobId: "down", DeviceId: "dev-7", SnmpDevice: &pb.SnmpDevice{Ip: "192.0.2.1"}}, out)
	down := sshTReceiveMonitoringResult(t, out)
	if down.Status != "failure" || down.PacketLossPercent != 100 || down.ResponseTimeMs != 0 {
		t.Fatalf("all probes lost result = %#v", down)
	}

	out = newResultQueue(1 << 20)
	rtts := []float64{12.5, 99.5, 33.5}
	calls := 0
	doPing = func(context.Context, string, int) (float64, error) {
		rtt := rtts[calls]
		calls++
		return rtt, nil
	}
	executePingJob(context.Background(), &pb.AgentJob{JobId: "up", DeviceId: "dev-7", SnmpDevice: &pb.SnmpDevice{Ip: "192.0.2.1"}}, out)
	up := sshTReceiveMonitoringResult(t, out)
	if up.Status != "success" || up.ResponseTimeMs != 12.5 || up.PacketLossPercent != 0 {
		t.Fatalf("successful ping result = %#v", up)
	}
}

func TestMutationDrainHTTPBodyExactContentLength(t *testing.T) {
	if err := drainHTTPBody(strings.NewReader("abc"), 3); err != nil {
		t.Fatalf("exact content length drain: %v", err)
	}
	if err := drainHTTPBody(strings.NewReader("abc"), 4); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short drain error = %v, want unexpected EOF", err)
	}
}

func TestMutationApplyInventoryRevisionRejectsCrossTypeAndMonotonic(t *testing.T) {
	pools := &jobPools{}
	pools.rejectedInventory.Store("")
	pools.applyInventoryRevision("inventory_update", 10)
	if got := pools.appliedRevision.Load(); got != 10 {
		t.Fatalf("applied revision = %d, want 10", got)
	}
	pools.applyInventoryRevision("inventory_update", 9)
	if got := pools.appliedRevision.Load(); got != 10 {
		t.Fatalf("older revision regressed applied revision to %d", got)
	}
	pools.rejectedInventory.Store("inventory_delete")
	pools.applyInventoryRevision("inventory_update", 11)
	if got := pools.appliedRevision.Load(); got != 10 {
		t.Fatalf("cross-type apply advanced refused stream revision to %d", got)
	}
	pools.rejectedInventory.Store("")
	pools.applyInventoryRevision("inventory_update", 11)
	if got := pools.appliedRevision.Load(); got != 11 {
		t.Fatalf("same-type apply after clearing refusal = %d, want 11", got)
	}
}

func TestMutationOneShotReserveFormula(t *testing.T) {
	for input, want := range map[int]int{1: 1, 25: 10, 100: 10, 10: 4} {
		if got := oneShotReserveFor(input); got != want {
			t.Fatalf("oneShotReserveFor(%d) = %d, want %d", input, got, want)
		}
	}
}

func TestMutationTargetGateReferenceLifecycle(t *testing.T) {
	gates := &targetGates{}
	release, waiters := gates.tryAcquire("device")
	if release == nil || waiters != 0 {
		t.Fatalf("first acquire release nil=%v waiters=%d", release == nil, waiters)
	}
	second, waiters := gates.tryAcquire("device")
	if second != nil || waiters != 1 {
		t.Fatalf("busy acquire release nil=%v waiters=%d, want nil,1", second == nil, waiters)
	}
	release()
	gates.mu.Lock()
	_, exists := gates.gates["device"]
	gates.mu.Unlock()
	if exists {
		t.Fatal("target gate survived its final release")
	}
}

func TestMutationRootIsOverlayExactMountFields(t *testing.T) {
	overlay := []byte("36 35 98:0 /mnt1 / rw,noatime - overlay overlay rw,lowerdir=/lower\n")
	if !rootIsOverlay(overlay) {
		t.Fatal("exact seven-field overlay mount was not recognized")
	}
	ext4 := []byte("36 35 98:0 /mnt1 / rw,noatime - ext4 /dev/sda1 rw\n")
	if rootIsOverlay(ext4) {
		t.Fatal("non-overlay root filesystem recognized as overlay")
	}
	notRoot := []byte("36 35 98:0 /mnt1 /container rw,noatime - overlay overlay rw\n")
	if rootIsOverlay(notRoot) {
		t.Fatal("overlay mount outside the root mount recognized as root overlay")
	}
}

func TestMutationSameHostKeyFileRequiresSizeMatch(t *testing.T) {
	dir := t.TempDir()
	firstPath := dir + "/first"
	secondPath := dir + "/second"
	if err := os.WriteFile(firstPath, []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondPath, []byte("different-size"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	firstAgain, err := os.Stat(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	if !sameHostKeyFile(first, firstAgain) {
		t.Fatal("two stats of one unmodified file must match")
	}
	if sameHostKeyFile(first, second) {
		t.Fatal("files with different sizes must not match")
	}
}

func TestMutationRootIsOverlayDashInFinalField(t *testing.T) {
	truncated := []byte("36 35 98:0 /mnt1 / rw,noatime -\n")
	if rootIsOverlay(truncated) {
		t.Fatal("mount entry ending at the dash was read past the field list")
	}
}

func TestMutationTokenBucketZeroRateRefundAndBackwardClock(t *testing.T) {
	now := time.Unix(100, 0)
	b := controlledMutationBucket(10, &now)
	b.setRate(0)
	b.tokens = 0
	b.refund()
	if b.tokens != 0 {
		t.Fatalf("zero-rate refund tokens = %v, want zero", b.tokens)
	}

	b = controlledMutationBucket(10, &now)
	b.last = now
	now = now.Add(-time.Second)
	b.refillLocked(now)
	if b.tokens != 1 || !b.last.Equal(time.Unix(100, 0)) {
		t.Fatalf("backward refill tokens/last = %v/%v", b.tokens, b.last)
	}
}
