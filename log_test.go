// Copyright (C) 2026 Graham McIntire
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

type testLogValuer struct{}

func (testLogValuer) LogValue() slog.Value {
	return slog.StringValue("resolved")
}

func TestLevelColor(t *testing.T) {
	tests := []struct {
		level slog.Level
		want  string
	}{
		{slog.LevelDebug, colorCyan},
		{slog.LevelInfo, colorGreen},
		{slog.LevelWarn, colorYellow},
		{slog.LevelError, colorRed},
	}
	for _, tt := range tests {
		got := levelColor(tt.level)
		if got != tt.want {
			t.Errorf("levelColor(%v) = %q, want %q", tt.level, got, tt.want)
		}
	}
}

func TestWriterSupportsColor(t *testing.T) {
	regular, err := os.CreateTemp(t.TempDir(), "agent.log")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = regular.Close() })
	if writerSupportsColor(regular) {
		t.Fatal("regular file must not receive ANSI colors")
	}

	terminal, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = terminal.Close() })
	if !writerSupportsColor(terminal) {
		t.Fatal("character device must support ANSI colors")
	}
}

func TestNewColorHandler(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)
	if h.level != slog.LevelDebug {
		t.Errorf("level = %v, want %v", h.level, slog.LevelDebug)
	}
}

func TestColorHandlerEnabled(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelWarn)

	if h.Enabled(context.Background(), slog.LevelDebug) {
		t.Error("expected Debug to be disabled with Warn level")
	}
	if !h.Enabled(context.Background(), slog.LevelWarn) {
		t.Error("expected Warn to be enabled")
	}
	if !h.Enabled(context.Background(), slog.LevelError) {
		t.Error("expected Error to be enabled")
	}
}

func TestColorHandlerHandle(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "test message", 0)
	r.AddAttrs(slog.String("key", "value"))

	err := h.Handle(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, "test message") {
		t.Errorf("expected 'test message' in output, got: %s", output)
	}
	if !strings.Contains(output, "key=value") {
		t.Errorf("expected 'key=value' in output, got: %s", output)
	}
	if strings.Contains(output, "\033[") {
		t.Errorf("buffer output contains ANSI escape sequence: %q", output)
	}
	if !strings.Contains(output, " INFO test message") {
		t.Errorf("expected plain INFO level in output, got: %s", output)
	}
}

func TestColorHandlerHandleWithColor(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)
	h.color = true

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "colored", 0)
	if err := h.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, colorGreen+"INFO"+colorReset) {
		t.Errorf("expected colored INFO level in output, got: %q", output)
	}
}

func TestColorHandlerWithAttrs(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	h2 := h.WithAttrs([]slog.Attr{slog.String("component", "test")})

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	err := h2.Handle(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, "component=test") {
		t.Errorf("expected 'component=test' in output, got: %s", output)
	}
}

func TestColorHandlerWithAttrsAppendsMultipleAfterExisting(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)
	derived := h.WithAttrs([]slog.Attr{slog.String("first", "one")}).
		WithAttrs([]slog.Attr{slog.String("second", "two"), slog.String("third", "three")})

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	if err := derived.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if output := buf.String(); !strings.HasSuffix(output, " msg first=one second=two third=three\n") {
		t.Fatalf("attributes are missing or reordered: %q", output)
	}
}

func TestColorHandlerWithGroup(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	h2 := h.WithGroup("mygroup")

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	r.AddAttrs(slog.String("key", "val"))
	err := h2.Handle(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, "mygroup.key=val") {
		t.Errorf("expected 'mygroup.key=val' in output, got: %s", output)
	}
}

func TestColorHandlerAttrsKeepOriginalGroup(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)
	derived := h.
		WithAttrs([]slog.Attr{slog.String("a", "one")}).
		WithGroup("g").
		WithAttrs([]slog.Attr{slog.String("b", "two")})

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	if err := derived.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, " a=one g.b=two") {
		t.Errorf("expected attrs to retain their original groups, got: %q", output)
	}
	if strings.Contains(output, "g.a=one") {
		t.Errorf("attr added before WithGroup was retroactively qualified: %q", output)
	}
}

func TestDerivedColorHandlersShareWriteLock(t *testing.T) {
	h := newColorHandler(io.Discard, slog.LevelInfo)
	withAttrs := h.WithAttrs([]slog.Attr{slog.String("a", "b")}).(*colorHandler)
	withGroup := h.WithGroup("group").(*colorHandler)
	if h.mu != withAttrs.mu || h.mu != withGroup.mu {
		t.Fatal("derived handlers do not share the writer mutex")
	}
}

func TestColorHandlerWithGroupNested(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	h2 := h.WithGroup("outer").WithGroup("inner")

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	r.AddAttrs(slog.String("k", "v"))
	err := h2.Handle(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, "outer.inner.k=v") {
		t.Errorf("expected 'outer.inner.k=v' in output, got: %s", output)
	}
}

func TestColorHandlerGroupValueUnderHandlerGroup(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	h2 := h.WithGroup("outer")

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	r.AddAttrs(slog.Group("inner", slog.String("k", "v")))
	if err := h2.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, "outer.inner.k=v") {
		t.Errorf("Handle() wrote %q, want it to contain %q", output, "outer.inner.k=v")
	}
}

func TestColorHandlerGroupValueSeparatesMembers(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	r.AddAttrs(slog.Group("g", slog.String("a", "one"), slog.String("b", "two")))
	if err := h.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !strings.Contains(output, " g.a=one g.b=two\n") {
		t.Errorf("Handle() wrote %q, want it to contain %q", output, " g.a=one g.b=two\n")
	}
}

func TestNewLogHandlerJSON(t *testing.T) {
	var buf bytes.Buffer
	h := newLogHandler(&buf, slog.LevelInfo, "json")
	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelWarn, "json message", 0)
	r.AddAttrs(slog.String("key", "value"))
	if err := h.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, buf.String())
	}
	if entry["level"] != "WARN" || entry["msg"] != "json message" || entry["key"] != "value" {
		t.Errorf("unexpected JSON entry: %#v", entry)
	}
}

func TestNewLogHandlerText(t *testing.T) {
	var buf bytes.Buffer
	h := newLogHandler(&buf, slog.LevelWarn, "text")
	color, ok := h.(*colorHandler)
	if !ok {
		t.Fatalf("newLogHandler text type = %T, want *colorHandler", h)
	}
	if color.level != slog.LevelWarn {
		t.Errorf("text handler level = %v, want %v", color.level, slog.LevelWarn)
	}
	if color.color {
		t.Error("buffer-backed text handler unexpectedly enabled ANSI color")
	}
}

func TestResolveLogFormat(t *testing.T) {
	tests := []struct {
		value     string
		want      string
		wantValid bool
	}{
		{"text", "text", true},
		{"json", "json", true},
		{"JSON", "json", true},
		{"Text", "text", true},
		{"xml", "text", false},
		{"", "text", false},
	}
	for _, tt := range tests {
		got, valid := resolveLogFormat(tt.value)
		if got != tt.want || valid != tt.wantValid {
			t.Errorf("resolveLogFormat(%q) = (%q, %v), want (%q, %v)", tt.value, got, valid, tt.want, tt.wantValid)
		}
	}
}

func TestAppendAttr(t *testing.T) {
	tests := []struct {
		name  string
		group string
		attr  slog.Attr
		want  string
	}{
		{
			name: "LogValuer",
			attr: slog.Any("key", testLogValuer{}),
			want: " key=resolved",
		},
		{
			name: "space is quoted",
			attr: slog.String("key", "two words"),
			want: ` key="two words"`,
		},
		{
			name: "equals is quoted",
			attr: slog.String("key", "left=right"),
			want: ` key="left=right"`,
		},
		{
			name: "quote is quoted",
			attr: slog.String("key", `say "hello"`),
			want: ` key="say \"hello\""`,
		},
		{
			name: "empty is quoted",
			attr: slog.String("key", ""),
			want: ` key=""`,
		},
		{
			name: "control character is quoted",
			attr: slog.String("key", "line\nbreak"),
			want: ` key="line\nbreak"`,
		},
		{
			name: "ordinary value is unquoted",
			attr: slog.String("key", "value"),
			want: " key=value",
		},
		{
			name: "group value qualifies its attributes",
			attr: slog.Group("group", slog.String("key", "value")),
			want: " group.key=value",
		},
		{
			name:  "handler group qualifies the key",
			group: "handler",
			attr:  slog.String("key", "value"),
			want:  " handler.key=value",
		},
		{
			name: "empty key attr is dropped",
			attr: slog.String("", "value"),
			want: "",
		},
		{
			name:  "empty key attr under group is dropped",
			group: "handler",
			attr:  slog.String("", "value"),
			want:  "",
		},
		{
			name: "empty group is dropped",
			attr: slog.Group("g"),
			want: "",
		},
		{
			name: "empty key inside group is dropped",
			attr: slog.Group("g", slog.String("", "x"), slog.String("k", "v")),
			want: " g.k=v",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(appendAttr(nil, tt.group, tt.attr)); got != tt.want {
				t.Errorf("appendAttr() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestColorHandlerWithGroupEmptyIsNoOp(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug)

	if got := h.WithGroup(""); got != slog.Handler(h) {
		t.Fatalf("WithGroup(%q) did not return the receiver", "")
	}

	nested := h.WithGroup("outer")
	if got := nested.WithGroup(""); got != nested {
		t.Fatalf("WithGroup(%q) on a grouped handler did not return the receiver", "")
	}

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	r.AddAttrs(slog.String("k", "v"))
	if err := nested.WithGroup("").Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if output := buf.String(); !strings.Contains(output, " outer.k=v\n") {
		t.Errorf("WithGroup(%q) changed the output, got %q", "", output)
	}
}

func TestColorHandlerDropsEmptyKeyAttrs(t *testing.T) {
	var buf bytes.Buffer
	h := newColorHandler(&buf, slog.LevelDebug).WithAttrs([]slog.Attr{slog.String("", "stored")})

	r := slog.NewRecord(time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC), slog.LevelInfo, "msg", 0)
	r.AddAttrs(slog.String("", "value"), slog.String("k", "v"))
	if err := h.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if strings.Contains(output, "=value") || strings.Contains(output, "=stored") {
		t.Errorf("empty-key attrs were rendered: %q", output)
	}
	if !strings.Contains(output, " k=v\n") {
		t.Errorf("expected ' k=v' in output, got: %q", output)
	}
}
