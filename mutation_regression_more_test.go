package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/towerops-app/towerops-agent/pb"
	"google.golang.org/protobuf/proto"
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
		t.Fatalf("oidEntrySize varint boundary input = %d, want 447", got)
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
	if err == nil || !strings.Contains(err.Error(), "batch_count=0") {
		t.Fatalf("empty snmpGetError = %v", err)
	}
	err = snmpGetError([]string{".1.2", ".1.10"}, time.Second, errors.New("boom"))
	// The full batch list is local-log detail only: on the wire it alone can
	// exceed the server's AgentError message bound (issue 192).
	if err == nil || strings.Contains(err.Error(), "batch=[") {
		t.Fatalf("snmpGetError carries the batch list on the wire = %v", err)
	}
	if !strings.Contains(err.Error(), "first=1.2, last=1.10") {
		t.Fatalf("snmpGetError lacks first/last = %v", err)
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

func TestMutationInventoryAssemblyExactBudgetAndAccounting(t *testing.T) {
	assembler := newInventoryAssembler()
	base := &pb.AgentInventoryUpdate{
		Revision: 1, FullSync: true, ChunkIndex: 1, ChunkCount: 2,
		RemoveJobIds: []string{""},
	}
	padding := maxInventoryAssemblyBytes - proto.Size(base)
	for {
		base.RemoveJobIds[0] = strings.Repeat("x", padding)
		delta := maxInventoryAssemblyBytes - proto.Size(base)
		if delta == 0 {
			break
		}
		padding += delta
	}
	if proto.Size(base) != maxInventoryAssemblyBytes {
		t.Fatalf("test update size = %d, want exact budget", proto.Size(base))
	}
	if assembler.start(base) != assemblyAccepted {
		t.Fatal("chunk exactly at the assembly budget rejected")
	}
	oversize := &pb.AgentInventoryUpdate{
		Revision: 1, FullSync: true, ChunkIndex: 2, ChunkCount: 2,
		RemoveJobIds: []string{"x"},
	}
	if assembler.start(oversize) != assemblyRefused {
		t.Fatal("chunk that crosses the exact assembly budget accepted")
	}
}

func TestMutationInventoryFootprintCountsJobsAndChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	defer pools.snmp.stop()
	defer pools.mikrotik.stop()
	defer pools.ping.stop()
	defer pools.checks.stop()
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	before := inventoryFootprintCurrent.Load()
	inventoryFootprintCurrent.Store(&inventoryFootprint{devices: 1, encodedBytes: 1, boundBytes: 1})
	t.Cleanup(func() { inventoryFootprintCurrent.Store(before) })
	update := &pb.AgentInventoryUpdate{
		Revision: 1, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
		Upserts:      []*pb.AgentJob{{JobId: "job", IntervalSeconds: 60}},
		UpsertChecks: []*pb.Check{{Id: "check", IntervalSeconds: 60}},
		RemoveJobIds: []string{"padding"},
	}
	applyInventoryUpdate(pools, scheduler, update, results)
	footprint := inventoryFootprintCurrent.Load()
	if footprint == nil || footprint.encodedBytes == 1 {
		t.Fatal("job plus check inventory footprint was not recorded")
	}
	// Jobs and checks both count toward the encoded bytes; the device count
	// falls back to the job count when no job carries a device id.
	if footprint.devices != 1 {
		t.Fatalf("footprint devices = %d, want 1", footprint.devices)
	}
	if footprint.boundBytes != maxInventoryAssemblyBytes {
		t.Fatalf("footprint bound = %d, want the assembly bound", footprint.boundBytes)
	}
}

func TestMutationIncrementalRevisionEqualityAndZeroDeviceSizing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	defer pools.snmp.stop()
	defer pools.mikrotik.stop()
	defer pools.ping.stop()
	defer pools.checks.stop()
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	full := &pb.AgentInventoryUpdate{
		Revision: 4, FullSync: true, ChunkIndex: 1, ChunkCount: 1,
		Upserts: []*pb.AgentJob{{JobId: "keep", IntervalSeconds: 60}},
	}
	applyInventoryUpdate(pools, scheduler, full, results)
	equal := &pb.AgentInventoryUpdate{
		Revision: 4,
		Upserts:  []*pb.AgentJob{{JobId: "stale", IntervalSeconds: 60}},
	}
	applyInventoryUpdate(pools, scheduler, equal, results)
	if _, present := scheduler.jobs["stale"]; present {
		t.Fatal("incremental update at the already-applied revision was not ignored")
	}

	before := int(pools.snmp.limit.Load())
	applySNMPConcurrencySizing(pools, 0)
	if got := int(pools.snmp.limit.Load()); got != before {
		t.Fatalf("zero device count resized SNMP pool from %d to %d", before, got)
	}
}

func TestMutationHostKeyUnchangedFileDoesNotMerge(t *testing.T) {
	path := t.TempDir() + "/known_hosts.json"
	if err := os.WriteFile(path, []byte(`{"tls:192.0.2.1:443":"fp"}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := newHostKeyStore(path)
	changed, err := s.mergeDiskLocked()
	if err != nil {
		t.Fatalf("merge unchanged file: %v", err)
	}
	if changed {
		t.Fatal("unchanged host key file merged as if it changed")
	}
}

func TestMutationHostKeyRefreshLogsReloadFailure(t *testing.T) {
	path := t.TempDir() + "/known_hosts.json"
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := newHostKeyStore(path)
	if err := os.WriteFile(path, []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	logs := captureMutationTestLog(t)
	if s.refresh() {
		t.Fatal("invalid host key file reported as a successful refresh")
	}
	if !strings.Contains(logs.String(), "failed to reload host key store") {
		t.Fatalf("reload failure was not logged: %q", logs.String())
	}
}

func TestMutationHostKeyPersistClearsExactlySnapshottedPendingGeneration(t *testing.T) {
	s := newHostKeyStore(t.TempDir() + "/known_hosts.json")
	s.keys["tls:192.0.2.2:443"] = "fp"
	s.gen = 1
	s.pending["tls:192.0.2.2:443"] = 1
	if err := s.persist(true); err != nil {
		t.Fatalf("persist: %v", err)
	}
	if _, present := s.pending["tls:192.0.2.2:443"]; present {
		t.Fatal("entry written by the exact snapshotted generation remained pending")
	}
}

func TestMutationHostKeyFirstUseSaveFailureDropsExactPendingGeneration(t *testing.T) {
	s := newHostKeyStore(t.TempDir() + "/known_hosts.json")
	original := hostKeyCreateTemp
	t.Cleanup(func() { hostKeyCreateTemp = original })
	hostKeyCreateTemp = func(string, string) (hostKeyTempFile, error) {
		return nil, errors.New("disk full")
	}
	if err := s.verify("tls:192.0.2.3:443", "fp"); err == nil {
		t.Fatal("first-use save failure unexpectedly trusted the host")
	}
	if _, present := s.pending["tls:192.0.2.3:443"]; present {
		t.Fatal("rolled-back first-use generation remained pending")
	}
}

func TestMutationHostKeyMigrationSaveFailureDropsExactPendingGeneration(t *testing.T) {
	s := newHostKeyStore(t.TempDir() + "/known_hosts.json")
	host := "ssh:192.0.2.4:22"
	s.keys[host] = "fp"
	original := hostKeyCreateTemp
	t.Cleanup(func() { hostKeyCreateTemp = original })
	hostKeyCreateTemp = func(string, string) (hostKeyTempFile, error) {
		return nil, errors.New("disk full")
	}
	if err := s.verifyKey(host, "fp", "ssh-ed25519"); err != nil {
		t.Fatalf("migration save failure should keep the verified legacy entry: %v", err)
	}
	if _, present := s.pending[host]; present {
		t.Fatal("rolled-back migration generation remained pending")
	}
}

func TestMutationHostKeyExactlySavedPendingEntryDoesNotSaveAgain(t *testing.T) {
	s := newHostKeyStore(t.TempDir() + "/known_hosts.json")
	host := "tls:192.0.2.5:443"
	s.keys[host] = "fp"
	s.gen = 1
	s.savedGen = 1
	s.pending[host] = 1
	original := hostKeyCreateTemp
	t.Cleanup(func() { hostKeyCreateTemp = original })
	hostKeyCreateTemp = func(string, string) (hostKeyTempFile, error) {
		return nil, errors.New("must not save")
	}
	if err := s.verify(host, "fp"); err != nil {
		t.Fatalf("entry already durable at its exact pending generation saved again: %v", err)
	}
}

func TestMutationHostKeyCoveredMigrationFailureDoesNotRollBack(t *testing.T) {
	s := newHostKeyStore(t.TempDir() + "/known_hosts.json")
	host := "ssh:192.0.2.6:22"
	s.keys[host] = "fp"
	original := hostKeyCreateTemp
	t.Cleanup(func() { hostKeyCreateTemp = original })
	hostKeyCreateTemp = func(string, string) (hostKeyTempFile, error) {
		s.mu.Lock()
		s.savedGen = s.gen
		s.mu.Unlock()
		return nil, errors.New("disk full")
	}
	if err := s.verifyKey(host, "fp", "ssh-ed25519"); err != nil {
		t.Fatalf("covered migration generation returned an error: %v", err)
	}
	if got := s.keys[host]; got != "ssh-ed25519 fp" {
		t.Fatalf("covered migration rolled back to %q", got)
	}
}

func TestMutationHostKeyDirectorySyncFailureIsLogged(t *testing.T) {
	s := newHostKeyStore(t.TempDir() + "/known_hosts.json")
	original := syncDirectory
	t.Cleanup(func() { syncDirectory = original })
	syncDirectory = func(string) error { return errors.New("dir sync failed") }
	logs := captureMutationTestLog(t)
	if err := s.persist(true); err != nil {
		t.Fatalf("persist: %v", err)
	}
	if !strings.Contains(logs.String(), "directory fsync failed") {
		t.Fatalf("directory sync failure was not logged: %q", logs.String())
	}
}

func TestMutationColorHandlerWithAttrsPreservesIndexes(t *testing.T) {
	base := &colorHandler{}
	derived, ok := base.WithAttrs([]slog.Attr{
		slog.String("first", "one"),
		slog.String("second", "two"),
		slog.String("third", "three"),
	}).(*colorHandler)
	if !ok {
		t.Fatal("WithAttrs did not return a colorHandler")
	}
	if len(derived.attrs) != 3 {
		t.Fatalf("attrs length = %d, want 3", len(derived.attrs))
	}
	for i, want := range []string{"first", "second", "third"} {
		if derived.attrs[i].attr.Key != want {
			t.Fatalf("attrs[%d].Key = %q, want %q", i, derived.attrs[i].attr.Key, want)
		}
	}
}

func TestMutationValidTrapPortExactBounds(t *testing.T) {
	for _, port := range []uint{1, 65535} {
		if !validTrapPort(port) {
			t.Errorf("valid trap port %d rejected", port)
		}
	}
	for _, port := range []uint{0, 65536} {
		if validTrapPort(port) {
			t.Errorf("invalid trap port %d accepted", port)
		}
	}
}

func mutationScheduleSpec(id string, payload *pb.AgentJob) scheduleSpec {
	return scheduleSpec{
		id:       id,
		interval: time.Minute,
		payload:  payload,
		submit:   func(context.Context, time.Time, func()) bool { return false },
	}
}

func TestMutationSchedulerRetiringMapMatchesGroup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newRecurringScheduler(ctx, newManualScheduleClock())
	defer s.cancelAll()

	// Seed each group's retiring map with a barrier that stays open until
	// the test ends. Admission must pick it up as the predecessor from the
	// matching map, and removal hands it straight back, so no retire
	// goroutine can delete the entry while the assertions read it.
	jobBarrier := make(chan struct{})
	checkBarrier := make(chan struct{})
	defer close(checkBarrier)
	defer close(jobBarrier)
	s.mu.Lock()
	s.retiringJobs["job-retire"] = jobBarrier
	s.retiringChecks["check-retire"] = checkBarrier
	s.mu.Unlock()

	payload := &pb.AgentJob{JobId: "job-retire"}
	s.replace(&s.jobs, []scheduleSpec{mutationScheduleSpec("job-retire", payload)})
	s.mu.Lock()
	if got := s.jobs["job-retire"].predecessor; got != (<-chan struct{})(jobBarrier) {
		s.mu.Unlock()
		t.Fatal("added job did not wait on the job barrier map")
	}
	s.mu.Unlock()
	s.replace(&s.jobs, nil)
	s.mu.Lock()
	jobRetired := s.retiringJobs["job-retire"] == (<-chan struct{})(jobBarrier)
	jobInChecks := s.retiringChecks["job-retire"] != nil
	s.mu.Unlock()
	if !jobRetired {
		t.Fatal("removed job was not retired through the job barrier map")
	}
	if jobInChecks {
		t.Fatal("removed job was retired through the check barrier map")
	}

	checkPayload := &pb.Check{Id: "check-retire"}
	checkSpec := mutationScheduleSpec("check-retire", nil)
	checkSpec.payload = checkPayload
	s.replace(&s.checks, []scheduleSpec{checkSpec})
	s.mu.Lock()
	if got := s.checks["check-retire"].predecessor; got != (<-chan struct{})(checkBarrier) {
		s.mu.Unlock()
		t.Fatal("added check did not wait on the check barrier map")
	}
	s.mu.Unlock()
	s.applyDelta(&s.checks, nil, map[string]struct{}{"check-retire": {}})
	s.mu.Lock()
	checkRetired := s.retiringChecks["check-retire"] == (<-chan struct{})(checkBarrier)
	checkInJobs := s.retiringJobs["check-retire"] != nil
	s.mu.Unlock()
	if !checkRetired {
		t.Fatal("removed check was not retired through the check barrier map")
	}
	if checkInJobs {
		t.Fatal("removed check was retired through the job barrier map")
	}
}

func mutationSchedulerWithInventory(t *testing.T, count int) (*recurringScheduler, map[string]*pb.AgentJob) {
	t.Helper()
	s := newRecurringScheduler(context.Background(), newManualScheduleClock())
	t.Cleanup(s.cancelAll)
	payloads := map[string]*pb.AgentJob{}
	specs := make([]scheduleSpec, 0, count)
	for i := range count {
		id := "job-" + strconv.Itoa(i)
		payload := &pb.AgentJob{JobId: id, IntervalSeconds: 60}
		payloads[id] = payload
		specs = append(specs, mutationScheduleSpec(id, payload))
	}
	s.replace(&s.jobs, specs)
	return s, payloads
}

func TestMutationSchedulerReplaceImmediateChangeExactBudget(t *testing.T) {
	s, payloads := mutationSchedulerWithInventory(t, 20)
	replacement := make([]scheduleSpec, 0, 20)
	for i := range 20 {
		id := "job-" + strconv.Itoa(i)
		payload := payloads[id]
		if i == 0 {
			payload = &pb.AgentJob{JobId: id, IntervalSeconds: 60, DeviceId: "changed"}
		}
		replacement = append(replacement, mutationScheduleSpec(id, payload))
	}
	s.replace(&s.jobs, replacement)
	if !s.jobs["job-0"].stagedImmediate {
		t.Fatal("one in-place change in an inventory of twenty was not immediate")
	}

	s, payloads = mutationSchedulerWithInventory(t, 20)
	replacement = replacement[:0]
	for i := range 20 {
		id := "job-" + strconv.Itoa(i)
		payload := payloads[id]
		if i < 2 {
			payload = &pb.AgentJob{JobId: id, IntervalSeconds: 60, DeviceId: "changed"}
		}
		replacement = append(replacement, mutationScheduleSpec(id, payload))
	}
	s.replace(&s.jobs, replacement)
	for _, id := range []string{"job-0", "job-1"} {
		if s.jobs[id].stagedImmediate {
			t.Fatalf("%s ran immediately when changes exceeded the exact budget", id)
		}
	}
}

func TestMutationSchedulerDeltaImmediateChangeExactBudget(t *testing.T) {
	s, _ := mutationSchedulerWithInventory(t, 20)
	one := []scheduleSpec{mutationScheduleSpec("job-0", &pb.AgentJob{JobId: "job-0", IntervalSeconds: 60, DeviceId: "changed"})}
	s.applyDelta(&s.jobs, one, nil)
	if !s.jobs["job-0"].stagedImmediate {
		t.Fatal("one delta change in an inventory of twenty was not immediate")
	}

	s, _ = mutationSchedulerWithInventory(t, 20)
	two := []scheduleSpec{
		mutationScheduleSpec("job-0", &pb.AgentJob{JobId: "job-0", IntervalSeconds: 60, DeviceId: "changed"}),
		mutationScheduleSpec("job-1", &pb.AgentJob{JobId: "job-1", IntervalSeconds: 60, DeviceId: "changed"}),
	}
	s.applyDelta(&s.jobs, two, nil)
	for _, id := range []string{"job-0", "job-1"} {
		if s.jobs[id].stagedImmediate {
			t.Fatalf("%s ran immediately when delta changes exceeded the exact budget", id)
		}
	}
}

func TestMutationSchedulerZeroIntervalUsesLegacyPhase(t *testing.T) {
	clock := newManualScheduleClock()
	s := newRecurringScheduler(context.Background(), clock)
	defer s.cancelAll()
	spec := mutationScheduleSpec("zero-interval", &pb.AgentJob{JobId: "zero-interval"})
	spec.interval = 0
	s.replace(&s.jobs, []scheduleSpec{spec})
	request := nextManualTimer(t, clock)
	if request.interval <= 0 || request.interval >= legacyJobInterval {
		t.Fatalf("zero-interval first stagger = %s, want a positive delay below %s", request.interval, legacyJobInterval)
	}
}

func TestMutationUbntCollectDurationBounds(t *testing.T) {
	if got := ubntCollectDuration(0); got != 3*time.Second {
		t.Fatalf("default collect duration = %s, want 3s", got)
	}
	if got := ubntCollectDuration(1); got != time.Millisecond {
		t.Fatalf("unit collect duration = %s, want 1ms", got)
	}
	if got := ubntCollectDuration(ubntMaxCollectMS); got != 30*time.Second {
		t.Fatalf("maximum collect duration = %s, want 30s", got)
	}
	if got := ubntCollectDuration(ubntMaxCollectMS + 1); got != 30*time.Second {
		t.Fatalf("clamped collect duration = %s, want 30s", got)
	}
}

func TestMutationUbntErrorAccountingAndFallbackAttempt(t *testing.T) {
	before := jobSummary.failed.Load()
	out := newResultQueueForAgentBytes(context.Background(), 1<<20)
	executeUbntDiscovery(context.Background(), &pb.AgentJob{JobId: "ubnt-missing"}, out)
	result := wantResult[*pb.UbntDiscoveryResult](t, out, "ubnt_discovery_result", time.Second)
	if result.ErrorMessage == "" {
		t.Fatal("missing UBNT config did not produce an error result")
	}
	if got := jobSummary.failed.Load(); got != before+1 {
		t.Fatalf("failed job count advanced by %d, want 1", got-before)
	}

	full := newResultQueueForAgentBytes(context.Background(), 1)
	full.byteUsage.Store(1)
	beforeDrops := full.dropped.Load()
	executeUbntDiscovery(context.Background(), &pb.AgentJob{JobId: "ubnt-full"}, full)
	if got := full.dropped.Load(); got != beforeDrops+2 {
		t.Fatalf("full result plus fallback drops = %d, want 2 (one per sendResult refusal, issue 197)", got-beforeDrops)
	}
}

func TestMutationThroughputDurationAndRateArithmetic(t *testing.T) {
	if !throughputDurationValid(throughputMaxDurationSeconds * time.Second) {
		t.Fatal("maximum throughput duration rejected")
	}
	if throughputDurationValid(throughputMaxDurationSeconds*time.Second + time.Nanosecond) {
		t.Fatal("duration one nanosecond over the maximum accepted")
	}
	if got := throughputMbps(2_000_000, 2*time.Second); got != 8 {
		t.Fatalf("throughput = %v Mbps, want 8", got)
	}
	if got := throughputMbps(1_000_000, 500*time.Millisecond); got != 16 {
		t.Fatalf("half-second throughput = %v Mbps, want 16", got)
	}
}

func TestMutationTokenBucketZeroRateReserve(t *testing.T) {
	now := time.Unix(100, 0)
	b := controlledMutationBucket(10, &now)
	b.setRate(0)
	b.tokens = 0
	if delay := b.reserve(); delay != 0 {
		t.Fatalf("zero-rate reserve delay = %s, want zero", delay)
	}
	if b.tokens != 0 {
		t.Fatalf("zero-rate reserve changed tokens to %v", b.tokens)
	}
}

func TestMutationIncrementalFootprintAndUnversionedUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pools := &jobPools{
		snmp:     newWorkerPool(1),
		mikrotik: newWorkerPool(1),
		ping:     newWorkerPool(1),
		checks:   newWorkerPool(1),
		notices:  make(chan outbound, 1),
		targets:  &targetGates{},
	}
	defer pools.snmp.stop()
	defer pools.mikrotik.stop()
	defer pools.ping.stop()
	defer pools.checks.stop()
	results := newResultQueueForAgentBytes(ctx, 8<<20)
	scheduler := newRecurringScheduler(ctx, realScheduleClock{})
	pools.scheduler = scheduler
	defer scheduler.cancelAll()

	before := inventoryFootprintCurrent.Load()
	sentinel := &inventoryFootprint{devices: 7, encodedBytes: 7000, boundBytes: 64 << 20}
	inventoryFootprintCurrent.Store(sentinel)
	t.Cleanup(func() { inventoryFootprintCurrent.Store(before) })
	update := &pb.AgentInventoryUpdate{
		Revision:     0,
		Upserts:      []*pb.AgentJob{{JobId: "job", IntervalSeconds: 60}},
		UpsertChecks: []*pb.Check{{Id: "check", IntervalSeconds: 60}},
	}
	pools.appliedRevision.Store(99)
	applyInventoryUpdate(pools, scheduler, update, results)
	if _, present := scheduler.jobs["job"]; !present {
		t.Fatal("unversioned incremental update was ignored as stale")
	}
	// An incremental update must not recompute the footprint: a delta's
	// size divided by the schedule size says nothing about what one device
	// costs (issue 196).
	if inventoryFootprintCurrent.Load() != sentinel {
		t.Fatal("incremental update recomputed the inventory footprint")
	}
}

func TestMutationZeroDeviceSizingDoesNotResizeFreshPool(t *testing.T) {
	pool := newWorkerPool(1)
	defer pool.stop()
	pools := &jobPools{snmp: pool}
	applySNMPConcurrencySizing(pools, 0)
	if got := int(pool.limit.Load()); got != 1 {
		t.Fatalf("zero device count resized fresh SNMP pool to %d", got)
	}
}

func TestMutationContainerMemoryLimitArithmeticAndFallback(t *testing.T) {
	if got := containerMemoryLimit(1000); got != 900 {
		t.Fatalf("container memory limit = %d, want 900", got)
	}
	original := readCgroupFile
	t.Cleanup(func() { readCgroupFile = original })
	calls := 0
	readCgroupFile = func(path string) ([]byte, error) {
		calls++
		if strings.HasSuffix(path, "memory.max") {
			return nil, errors.New("missing")
		}
		return []byte("1000"), nil
	}
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	configureMemoryLimit()
	if got := debug.SetMemoryLimit(-1); got != 900 {
		t.Fatalf("memory limit after v1 fallback = %d, want 900", got)
	}
	if calls != 2 {
		t.Fatalf("cgroup reads = %d, want v2 then v1 fallback", calls)
	}
}

func TestMutationJobSummaryActivityBits(t *testing.T) {
	if jobSummaryHasActivity(0, 0, 0, 0) {
		t.Fatal("zero job summary counters reported activity")
	}
	for i, values := range [][4]uint64{{1, 0, 0, 0}, {0, 1, 0, 0}, {0, 0, 1, 0}, {0, 0, 0, 1}} {
		if !jobSummaryHasActivity(values[0], values[1], values[2], values[3]) {
			t.Fatalf("activity case %d was not reported", i)
		}
	}
}
