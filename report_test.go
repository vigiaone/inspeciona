package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// Reporting (report.go) is off by default and refuses what would send a secret elsewhere or
// leave a headless app with nobody watching it.
func TestReporting(t *testing.T) {
	c := defaultConfig()
	if c.VigiaCentral.Enabled() || c.headless() {
		t.Fatal("reporting must be off by default")
	}
	if err := startReporting(context.Background(), c, nil, ":8080", nil); err != nil {
		t.Fatalf("off: %v", err)
	}
	for body, want := range map[string]string{
		"panel: false\n": "needs vigia_central",
		"vigia_central: {url: https://c.example, token_env: " + envPrefix + "_SECRET}\n": "VIGIA_CENTRAL_", // not another of the app's secrets
		"vigia_central: {token_env: VIGIA_CENTRAL_TOKEN}\n":                              "without url",
	} {
		_, err := parseConfig([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error echoes a value: %v", err)
		}
	}
	hl, err := parseConfig([]byte("vigia_central: {url: \"http://127.0.0.1:1\", token_env: VIGIA_CENTRAL_TOKEN}\npanel: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseHeadlessPanel(hl); err == nil {
		t.Error("a headless installation started the panel")
	}
	if err := refuseHeadlessPanel(defaultConfig()); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Setenv("VIGIA_CENTRAL_TOKEN", "")
	if err := startReporting(ctx, hl, nil, "127.0.0.1:0", nil); err == nil {
		t.Error("an empty token variable was accepted")
	}
	t.Setenv("VIGIA_CENTRAL_TOKEN", "t")
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := startReporting(ctx, hl, st.db, ":8080", nil); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("headless on every address: %v", err)
	}
}

// TestPulse: the headless health's own check is the worker's last tick.
func TestPulse(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := &worker{st: st, cfg: defaultConfig(), now: func() time.Time { return now }, logw: io.Discard}
	if err := w.pulse(); err == nil {
		t.Fatal("pulse before any tick")
	}
	w.runner().TickOnce(context.Background())
	if err := w.pulse(); err != nil {
		t.Fatalf("pulse right after a tick: %v", err)
	}
	now = now.Add(time.Hour)
	if err := w.pulse(); err == nil {
		t.Fatal("pulse an hour later")
	}
}

// Each stored collection queues one summary, keyed by the cluster's name, in its transaction:
// counts only, never an image, a workload or a finding. One that could not be stored says so with
// the counts still open; one replaced by a newer says nothing. Nothing is queued when reporting
// is off.
func TestReportCluster(t *testing.T) {
	f, pass := clocked(t)
	w := &worker{st: f.st, cfg: f.s.cfg, now: f.s.now, logw: io.Discard}
	last := func(want int) report.InspecionaCluster {
		t.Helper()
		var (
			kind, key, data string
			r               report.InspecionaCluster
		)
		n := f.count(t, `SELECT COUNT(*) FROM report_queue`) // one per cluster, the last
		if n != want {
			t.Fatalf("%d queued, want %d", n, want)
		}
		if n == 0 {
			return r
		}
		if err := f.st.db.QueryRow(`SELECT kind, key, data FROM report_queue ORDER BY id DESC LIMIT 1`).Scan(&kind, &key, &data); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(data), &r); err != nil || kind != report.KindInspecionaCluster || key != "gcn" {
			t.Fatalf("%s %s: %v", kind, key, err)
		}
		for _, leak := range []string{ours, theirs, "CVE-", "KSV", "private-key", "/etc/key", "huge", "thing", "n1", "cis"} {
			if strings.Contains(data, leak) {
				t.Errorf("the summary holds %q: %s", leak, data)
			}
		}
		sum := 0
		for _, bySev := range r.ByKind {
			for _, c := range bySev {
				sum += c
			}
		}
		if sum != r.Open {
			t.Errorf("by_kind adds up to %d, open %d", sum, r.Open)
		}
		return r
	}
	f.store(t, day(), nil)
	last(0) // reporting off
	f.st.queueCluster = w.reportCluster

	pass(oneDay)
	c := f.store(t, append(day(), img(theirs, "9", "thing", vuln("CVE-2026-1", "critical", ""), vuln("CVE-2026-7", "critical", ""))), []string{wire.Node})
	r := last(1)
	if r.State != colPartial || len(r.NotRead) != 1 || r.NotRead[0] != wire.Node || r.FirstCollection || r.Images != 2 || r.Rebuild != 1 ||
		r.Open != c.Open || r.New != 1 || r.Appeared != 1 || r.Resolved != 0 || r.ByKind[wire.Vuln]["critical"] != 3 || !r.At.Equal(f.s.now()) {
		t.Fatalf("%+v (collection %+v)", r, c)
	}
	open := r.Open

	pass(oneDay)
	id := f.deliver(t, day(), nil)
	if err := f.st.failCollection(t.Context(), id, "full", f.s.now()); err != nil {
		t.Fatal(err)
	}
	if r = last(1); r.State != colFailed || !r.At.Equal(f.s.now()) || r.Open != open || r.Appeared != 0 || r.Images != 2 || len(r.NotRead) != 0 {
		t.Fatalf("%+v", r)
	}
	if err := f.st.failCollection(t.Context(), id, "full", f.s.now().Add(time.Hour)); err != nil { // already failed: said once
		t.Fatal(err)
	}
	if again := last(1); !again.At.Equal(r.At) {
		t.Errorf("reported twice: %s", again.At)
	}
}
