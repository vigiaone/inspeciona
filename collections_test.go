package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/collect"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

const testClusters = "timezone: UTC\nclusters: [{name: gcn}]\nown_images: [registry.example.com/images/]\n"

const ours, theirs = "registry.example.com/images/app", "docker.io/library/thing"

func deployment(name string) wire.Workload {
	return wire.Workload{Namespace: "apps", Kind: "Deployment", Name: name}
}

func img(repo, tag, workload string, vs ...wire.VulnRow) wire.Item {
	m := &wire.Image{Repo: repo, Tag: tag, Workloads: []wire.Workload{deployment(workload)}, Vulns: vs}
	for _, v := range vs {
		m.Counts.Add(v.Severity, 1)
	}
	return wire.Item{Image: m}
}

func vuln(id, sev, fixed string) wire.VulnRow {
	return wire.VulnRow{ID: id, Package: "openssl", Version: "1", Fixed: fixed, Severity: sev, Title: "a title", OS: true}
}

func checks(kind, name string, ids ...string) wire.Item {
	r := &wire.Resource{Kind: kind, Namespace: "apps", Type: "Deployment", Name: name, Checks: []wire.CheckRow{}}
	for _, id := range ids {
		r.Checks = append(r.Checks, wire.CheckRow{ID: id, Severity: "high", Title: "runs as root"})
	}
	return wire.Item{Resource: r}
}

// day is a small cluster with something of every kind.
func day() []wire.Item {
	return []wire.Item{
		img(ours, "1", "app", vuln("CVE-2026-1", "critical", "2"), vuln("CVE-2026-2", "high", "")),
		img(theirs, "9", "thing", vuln("CVE-2026-1", "critical", "")),
		{Secrets: &wire.Secrets{Repo: theirs, Tag: "9", Rows: []wire.SecretRow{{Rule: "private-key", Severity: "high", Title: "Key", Target: "/etc/key"}}}},
		checks(wire.Config, "app", "KSV001"), checks(wire.Config, "thing"), checks(wire.Config, "huge"),
		checks(wire.RBAC, "role", "KSV041"),
		{Benchmark: &wire.Benchmark{Name: "cis", RunAt: time.Unix(1e9, 0), Pass: 9, Fail: 1, Controls: []wire.ControlRow{{ID: "1.1", Severity: "high", Title: "c"}}}},
		{Benchmark: &wire.Benchmark{Name: "kube-bench", Node: "n1", RunAt: time.Unix(1e9, 0), Pass: 9, Warn: 1, Controls: []wire.ControlRow{{ID: "4.1", Severity: "low", Title: "w", Warn: true}}}},
		{Secrets: &wire.Secrets{Repo: ours, Tag: "1", Rows: []wire.SecretRow{}}},
	}
}

var testOptions = collect.Options{Severities: []string{"critical", "high"}, UnknownScore: 9}

// deliver sends the items through the API as the collector does; missing kinds were not read.
func (f *fixture) deliver(t *testing.T, items []wire.Item, missing []string, o ...collect.Options) int64 {
	t.Helper()
	res := collect.Result{Items: items, Sources: map[string]wire.Source{}}
	for _, k := range wire.Kinds {
		res.Sources[k] = wire.Source{OK: !slices.Contains(missing, k), Reports: 1}
	}
	opts := testOptions
	if len(o) > 0 {
		opts = o[0]
	}
	s := &collect.Sender{URL: f.ts.URL, Token: f.token(t, scopeCollect, clusterScope("gcn")), Version: "test", Client: f.anon}
	id, _, err := s.Send(t.Context(), "gcn", f.s.now(), opts, res)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// store delivers and processes.
func (f *fixture) store(t *testing.T, items []wire.Item, missing []string, o ...collect.Options) collection {
	t.Helper()
	c, err := f.st.processCollection(t.Context(), f.deliver(t, items, missing, o...), f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func seedCluster(t *testing.T, f *fixture) {
	t.Helper()
	f.store(t, day(), nil)
}

func clocked(t *testing.T) (*fixture, func(time.Duration)) {
	f := newFixture(t, testClusters, "editor")
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	f.s.now = func() time.Time { return now }
	return f, func(d time.Duration) { now = now.Add(d) }
}

const oneDay = 24 * time.Hour

func want(t *testing.T, what string, c collection, fresh, gone int) {
	t.Helper()
	if c.New != fresh || c.Gone != gone {
		t.Errorf("%s: %d new and %d gone, want %d and %d", what, c.New, c.Gone, fresh, gone)
	}
}

func TestFirstCollectionIsNotNews(t *testing.T) {
	f, pass := clocked(t)
	c := f.store(t, day(), nil)
	want(t, "first", c, 0, 0)
	if !c.Seed || c.State != colComplete || c.Open != 8 || c.Critical != 2 || c.Images != 2 || c.Counts[wire.Vuln]["critical"] != 2 {
		t.Fatalf("first: %+v", c)
	}
	if !slices.Equal(c.Unscanned, []string{"apps/Deployment/huge"}) {
		t.Errorf("unscanned: %v", c.Unscanned)
	}
	again, err := f.st.processCollection(t.Context(), c.ID, f.s.now())
	if err != nil || again.New != 0 || again.State != colComplete {
		t.Fatalf("processed twice: %v %+v", err, again)
	}
	pass(oneDay)
	c = f.store(t, append(day(), checks(wire.Config, "other", "KSV001")), nil)
	want(t, "second", c, 1, 0)
	if c.Seed {
		t.Error("the second is not the first")
	}
}

// A kind read for the first time later on is baseline too; the others' news still count.
func TestKindFirstReadLater(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), []string{wire.RBAC})
	pass(oneDay)
	c := f.store(t, day(), nil)
	want(t, "RBAC's first reading", c, 0, 0)
	if c.Counts[wire.RBAC]["high"] != 1 {
		t.Errorf("counts: %v", c.Counts)
	}
}

// What was not read in full resolves nothing.
func TestPartialResolvesNothing(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(30 * oneDay)
	c := f.store(t, []wire.Item{checks(wire.Config, "app")}, []string{wire.Vuln, wire.Secret, wire.RBAC, wire.Node, wire.Compliance})
	want(t, "partial", c, 0, 1) // only the configuration, which was read
	if c.State != colPartial || len(c.Missing()) != 5 || c.Images != 2 {
		t.Errorf("partial: %+v", c)
	}
}

func TestComesBack(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	fs, _, _ := f.st.findings(t.Context(), findingFilter{Kind: wire.Config}, 10, 0)
	if err := f.st.setIgnored(t.Context(), fs[0].ID, true, "ana", f.s.now()); err != nil {
		t.Fatal(err)
	}
	fixed := day()
	fixed[3] = checks(wire.Config, "app")
	pass(oneDay)
	want(t, "fixed", f.store(t, fixed, nil), 0, 1)
	pass(oneDay)
	c := f.store(t, day(), nil)
	want(t, "back", c, 1, 0)
	x, err := f.st.finding(t.Context(), fs[0].ID)
	if err != nil || x.State() != stateOpen || x.Baseline {
		t.Fatalf("back means news, and the old ignore is over: %v %+v", err, x)
	}
}

// An update that does not fix a vulnerability is the same finding; one that does resolves it.
func TestImageUpdated(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(oneDay)
	next := day()
	v := vuln("CVE-2026-2", "high", "3")
	v.Version = "1.1"
	next[0] = img(ours, "2", "app", v)
	want(t, "updated", f.store(t, next, nil), 0, 1)
	fs, _, _ := f.st.findings(t.Context(), findingFilter{Query: "images/app", Kind: wire.Vuln}, 10, 0)
	if len(fs) != 1 || fs[0].Version != "1.1" || fs[0].Fixed != "3" {
		t.Fatalf("%+v", fs)
	}
	ms, n, _ := f.st.images(t.Context(), imagesAll, "", nil, 10, 0)
	if n != 2 || slices.ContainsFunc(ms, func(m image) bool { return m.Tag == "1" }) {
		t.Errorf("the old tag is still in use: %+v", ms)
	}
}

// The operator deletes a report before making the next one: an image missing for some days
// keeps its findings, also when another tag of the same image was reported.
func TestMissingReportIsCarried(t *testing.T) {
	f, pass := clocked(t)
	two := append(day(), img(ours, "old", "legacy", vuln("CVE-2026-7", "critical", "")))
	f.store(t, two, nil)
	pass(oneDay)
	want(t, "one tag not reported", f.store(t, day(), nil), 0, 0)
	pass(oneDay)
	want(t, "reported again", f.store(t, two, nil), 0, 0)
	pass(oneDay)
	want(t, "the whole image not reported", f.store(t, day()[1:], nil), 0, 0)
	pass(30 * oneDay)
	want(t, "nothing was read for a month: its silence has just begun", f.store(t, day()[1:], []string{wire.Vuln}), 0, 0)
	want(t, "seen again", f.store(t, two, nil), 0, 0)
	pass(8 * oneDay)
	want(t, "the first reading after a gap", f.store(t, day()[1:], nil), 0, 0)
	pass(oneDay)
	want(t, "within the week", f.store(t, day()[1:], nil), 0, 0)
	pass(20 * oneDay)
	want(t, "nobody read for weeks: that is no silence", f.store(t, day()[1:], nil), 0, 0)
	for range 4 { // the gap counted for two days
		pass(oneDay)
		want(t, "still within the week", f.store(t, day()[1:], nil), 0, 0)
	}
	pass(oneDay)
	want(t, "gone for good", f.store(t, day()[1:], nil), 0, 3)
	if _, n, _ := f.st.images(t.Context(), imagesAll, "", nil, 10, 0); n != 1 {
		t.Errorf("%d images", n)
	}
}

// A finished Job keeps an old image around: it does not count while something runs that image.
func TestFinishedJobIsNotInUse(t *testing.T) {
	f, _ := clocked(t)
	old := img(ours, "0", "x", vuln("CVE-2020-1", "critical", "1"))
	old.Image.Workloads = []wire.Workload{{Namespace: "apps", Kind: "CronJob", Name: "x", Job: true}}
	if c := f.store(t, append(day(), old), nil); c.Critical != 2 || c.Images != 2 {
		t.Errorf("a finished Job counted: %+v", c)
	}
}

// Listing more severities is not news from the cluster.
func TestListingChanged(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(oneDay)
	more := day()
	more[0].Image.Vulns = append(more[0].Image.Vulns, vuln("CVE-2026-3", "medium", ""))
	o := testOptions
	o.Severities = []string{"critical", "high", "medium"}
	want(t, "more severities", f.store(t, more, nil, o), 0, 0)
	pass(oneDay)
	more[0].Image.Vulns = append(more[0].Image.Vulns, vuln("CVE-2026-4", "medium", ""))
	want(t, "then a real one", f.store(t, more, nil, o), 1, 0)
}

func TestNewCollectionReplacesTheOpenOne(t *testing.T) {
	f, _ := clocked(t)
	a, err := f.st.beginCollection(t.Context(), wire.Begin{Cluster: "gcn", StartedAt: f.s.now()}, "t", f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	f.store(t, day(), nil)
	if c, _ := f.st.collection(t.Context(), a.ID); c.State != colInterrupted {
		t.Errorf("state %s", c.State)
	}
	if err := f.st.addPart(t.Context(), a.ID, 1, []byte(`{}`), 0); err != errState {
		t.Errorf("a part of a given up collection: %v", err)
	}
}

func TestExceptions(t *testing.T) {
	f, _ := clocked(t)
	f.store(t, day(), nil)
	count := func(state string) int {
		_, n, err := f.st.findings(t.Context(), findingFilter{State: state}, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tc := range []struct {
		e    exception
		want int
	}{
		{exception{Ident: "CVE-2026-1"}, 2},                             // everywhere
		{exception{Ident: "CVE-2026-1", Resource: ours}, 1},             // in one image
		{exception{Resource: "registry.example.com/images/"}, 2},        // everything of ours
		{exception{Resource: "registry.example.com/images"}, 0},         // no slash: an exact name
		{exception{Resource: "apps/", Kind: wire.RBAC}, 1},              // one kind
		{exception{Resource: "apps/Deployment/app", Cluster: "gcn"}, 1}, // one resource
	} {
		tc.e.Reason, tc.e.CreatedBy = "r", "t"
		x, err := f.st.addException(t.Context(), tc.e, f.s.now())
		if err != nil {
			t.Fatal(err)
		}
		if got := count(stateExcepted); got != tc.want || count(stateOpen) != 8-tc.want {
			t.Errorf("%+v covers %d, want %d", tc.e, got, tc.want)
		}
		if err := f.st.deleteException(t.Context(), x.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, field, _ := checkException(exception{Kind: wire.Vuln, Reason: "all"}, nil); field != "resource" {
		t.Error("an exception for a whole kind was accepted")
	}
}

// TestPanel walks what an editor does, and what a viewer can't.
func TestPanel(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(oneDay)
	f.store(t, append(day()[:len(day())-1], checks(wire.Config, "other", "KSV009"), day()[8]), nil)
	_, body := f.get(f.client, "/")
	for _, w := range []string{"gcn", "apps/Deployment/other", `href="/rebuild?cluster=gcn"`} {
		if !strings.Contains(body, w) {
			t.Errorf("the summary misses %q", w)
		}
	}
	if _, body := f.get(f.client, "/rebuild"); !strings.Contains(body, ours) || strings.Contains(body, theirs) {
		t.Error("to rebuild lists only our images with a fix")
	}
	if _, body := f.get(f.client, "/images"); !strings.Contains(body, "gcn: apps/Deployment/huge") {
		t.Error("the workload that was not scanned is not shown")
	}
	if _, body := f.get(f.client, "/findings?fixable=1&severity=critical&q=images%2F"); !strings.Contains(body, "CVE-2026-1") || strings.Contains(body, theirs) {
		t.Error("the filters")
	}
	fs, _, _ := f.st.findings(t.Context(), findingFilter{Severity: "critical"}, 1, 0)
	path := "/findings/" + itoa(fs[0].ID)
	res := f.post(f.client, path+"/ignore", url.Values{"back": {"severity=critical&evil=1"}})
	if q := res.Request.URL.Query(); res.StatusCode != 200 || q.Get("done") != "ignored" || q.Get("severity") != "critical" || q.Has("evil") {
		t.Errorf("ignore came back to %s", res.Request.URL)
	}
	f.post(f.client, path+"/reopen", nil)
	f.post(f.client, path+"/except", url.Values{"reason": {"known"}})
	if x, _ := f.st.finding(t.Context(), fs[0].ID); x.State() != stateExcepted {
		t.Errorf("state %s", x.State())
	}
	if res := f.post(f.client, "/exceptions", url.Values{"kind": {wire.Vuln}, "reason": {"all"}}); res.StatusCode != 422 {
		t.Errorf("an exception for everything: %d", res.StatusCode)
	}
	if res := f.post(f.client, "/findings/999999/ignore", nil); res.StatusCode != 404 {
		t.Errorf("ignore missing: %d", res.StatusCode)
	}

	vw := newFixture(t, testClusters, "viewer")
	seedCluster(t, vw)
	if _, body := vw.get(vw.client, "/findings"); strings.Contains(body, "/ignore") {
		t.Error("a viewer sees the forms")
	}
	for _, p := range []string{"/findings/1/ignore", "/findings/1/reopen", "/findings/1/except", "/exceptions", "/exceptions/1/delete"} {
		if res := vw.post(vw.client, p, nil); res.StatusCode != 403 {
			t.Errorf("viewer %s: %d", p, res.StatusCode)
		}
	}
}

// TestCollectionLimits: a collection can't outgrow the worker, nor a cluster's queue grow
// without end, and a queued one whose job was lost is given up.
func TestCollectionLimits(t *testing.T) {
	f := newFixture(t, testClusters, "")
	ctx, now := t.Context(), f.s.now()
	begin := func() collection {
		t.Helper()
		c, err := f.st.beginCollection(ctx, wire.Begin{Cluster: "gcn", StartedAt: now}, "token:t", now)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	big := []byte(strings.Repeat("x", maxCollection/2))
	c := begin()
	for part, want := range []error{nil, nil, errTooBig} {
		if err := f.st.addPart(ctx, c.ID, part+1, big, 0); !errors.Is(err, want) {
			t.Errorf("part %d: %v, want %v", part+1, err, want)
		}
	}
	if err := f.st.addPart(ctx, c.ID, 2, big, 0); err != nil {
		t.Errorf("the same part again counts once: %v", err)
	}
	for range maxQueued {
		c := begin()
		if err := f.st.addPart(ctx, c.ID, 1, []byte(`{"items":[]}`), 0); err != nil {
			t.Fatal(err)
		}
		if err := f.st.finishCollection(ctx, c.ID, wire.Finish{Parts: 1}, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.st.beginCollection(ctx, wire.Begin{Cluster: "gcn", StartedAt: now}, "token:t", now); !errors.Is(err, errBusy) {
		t.Errorf("one more than the queue takes: %v", err)
	}
	if _, err := f.st.upkeep(ctx, 365*24*time.Hour, now.Add(staleQueued+time.Hour)); err != nil {
		t.Fatal(err)
	}
	cs, _, err := f.st.collections(ctx, "gcn", 1, 0)
	if err != nil || cs[0].State != colFailed || cs[0].Error != "lost" {
		t.Errorf("a lost one: %+v %v", cs, err)
	}
	begin() // and the queue is free again
}

// TestExceptRetiredCluster: an exception made from a finding whose cluster left the file stays
// that cluster's; it never becomes one for every cluster.
func TestExceptRetiredCluster(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	f.store(t, []wire.Item{{Resource: &wire.Resource{Kind: wire.Config, Namespace: "a", Type: "Deployment", Name: "x", Checks: []wire.CheckRow{{ID: "C1", Severity: "high", Title: "t"}}}}}, nil)
	if _, err := f.st.db.Exec(`UPDATE findings SET cluster = 'retired'`); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := f.st.db.QueryRow(`SELECT id FROM findings`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	f.post(f.client, "/findings/"+itoa(id)+"/except", url.Values{"reason": {"known"}})
	var cluster string
	if err := f.st.db.QueryRow(`SELECT cluster FROM exceptions`).Scan(&cluster); err != nil || cluster != "retired" {
		t.Errorf("the exception is for %q (%v)", cluster, err)
	}
}

// TestPartsAtTheSameTime: parts sent together are counted one after the other, so they can't
// pass the limit side by side.
func TestPartsAtTheSameTime(t *testing.T) {
	f := newFixture(t, testClusters, "")
	c, err := f.st.beginCollection(t.Context(), wire.Begin{Cluster: "gcn", StartedAt: f.s.now()}, "token:t", f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(strings.Repeat("x", maxCollection/4))
	errs := make(chan error)
	for part := range 8 {
		go func() { errs <- f.st.addPart(context.Background(), c.ID, part+1, body, 0) }()
	}
	kept := 0
	for range 8 {
		switch err := <-errs; {
		case err == nil:
			kept++
		case !errors.Is(err, errTooBig):
			t.Error(err)
		}
	}
	if kept != 4 {
		t.Errorf("%d parts of a quarter each were kept, want 4", kept)
	}
}

func secretsOf(repo, tag string, rules ...string) wire.Item {
	s := &wire.Secrets{Repo: repo, Tag: tag, Rows: []wire.SecretRow{}}
	for _, r := range rules {
		s.Rows = append(s.Rows, wire.SecretRow{Rule: r, Severity: "high", Title: "Key", Target: "/k"})
	}
	return wire.Item{Secrets: s}
}

// One tag's missing report closes nothing that was found in it, although the other tag's came.
func TestOneTagNotRead(t *testing.T) {
	f, pass := clocked(t)
	both := append(day(), img(ours, "old", "app", vuln("CVE-2026-7", "critical", "")), secretsOf(ours, "old", "key"))
	f.store(t, both, nil)
	pass(oneDay)
	want(t, "no secrets report of a tag", f.store(t, both[:len(both)-1], nil), 0, 0)
	pass(oneDay)
	// the same workload uses both tags (an init container): this is no update
	want(t, "no reports of a tag", f.store(t, day(), nil), 0, 0)
	pass(oneDay)
	clean := append(day(), img(ours, "old", "app"), secretsOf(ours, "old"))
	want(t, "both read, and clean", f.store(t, clean, nil), 0, 2)
}

// What was ignored comes back to the list when it gets worse, not when it gets better.
func TestIgnoredGetsWorse(t *testing.T) {
	f, pass := clocked(t)
	with := func(sev string) []wire.Item { return append(day(), img(ours, "1", "app", vuln("CVE-2026-9", sev, ""))) }
	f.store(t, with("medium"), nil)
	get := func() finding {
		fs, _, err := f.st.findings(t.Context(), findingFilter{Query: "CVE-2026-9", State: stateAll}, 10, 0)
		if err != nil || len(fs) != 1 {
			t.Fatalf("%v %+v", err, fs)
		}
		return fs[0]
	}
	if _, err := f.st.db.Exec(f.st.q(`UPDATE findings SET ignored_at = ?, ignored_by = 'x' WHERE id = ?`), dbTime(f.s.now()), get().ID); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ sev, state string }{{"low", stateIgnored}, {"low", stateIgnored}, {"critical", stateOpen}} {
		pass(oneDay)
		f.store(t, with(step.sev), nil)
		if got := get().State(); got != step.state {
			t.Errorf("%s: %s, want %s", step.sev, got, step.state)
		}
	}
}

// A collection whose worker died is not stored over a newer one.
func TestOldAfterNew(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	old := f.deliver(t, day(), nil)
	pass(time.Hour)
	want(t, "the newer one", f.store(t, append(day(), checks(wire.Config, "other", "KSV001")), nil), 1, 0)
	c, err := f.st.processCollection(t.Context(), old, f.s.now())
	if err != nil || c.State != colFailed || c.Error != "superseded" || c.Gone != 0 {
		t.Fatalf("%v %+v", err, c)
	}
	if n := f.count(t, `SELECT COUNT(*) FROM parts`); n != 0 {
		t.Errorf("%d parts left", n)
	}
}

func (f *fixture) count(t *testing.T, query string) (n int) {
	t.Helper()
	if err := f.st.db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A collection that lost a part is refused: what is not in it would look fixed.
func TestLostPart(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(8 * oneDay)
	id := f.deliver(t, day(), nil)
	if _, err := f.st.db.Exec(`DELETE FROM parts`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.processCollection(t.Context(), id, f.s.now()); !errors.Is(err, errParts) {
		t.Fatalf("%v", err)
	}
	if n := f.count(t, `SELECT COUNT(*) FROM findings WHERE gone_at IS NOT NULL OR silent_since IS NOT NULL`); n != 0 {
		t.Errorf("%d findings touched", n)
	}
}

// Begins, finishes and the worker at the same time, on one cluster: no queued collection ever
// lacks a part, the queue keeps its size and nothing fails because the database was busy.
func TestDeliveriesAtTheSameTime(t *testing.T) {
	f := newFixture(t, testClusters, "")
	ctx, now := context.Background(), f.s.now()
	errs := make(chan error)
	for range maxBegun {
		go func() {
			c, err := f.st.beginCollection(ctx, wire.Begin{Cluster: "gcn", StartedAt: now}, "token:t", now)
			if err == nil {
				err = f.st.addPart(ctx, c.ID, 1, []byte(`{"items":[]}`), 0)
			}
			if err == nil {
				err = f.st.finishCollection(ctx, c.ID, wire.Finish{Parts: 1}, now)
			}
			errs <- err
		}()
	}
	for range maxBegun {
		if err := <-errs; err != nil && !errors.Is(err, errState) && !errors.Is(err, errBusy) && !errors.Is(err, errParts) {
			t.Error(err)
		}
	}
	queued := f.count(t, `SELECT COUNT(*) FROM collections WHERE state = 'queued'`)
	if whole := f.count(t, `SELECT COUNT(*) FROM collections c JOIN parts p ON p.collection_id = c.id WHERE c.state = 'queued'`); queued == 0 || queued > maxQueued || whole != queued {
		t.Fatalf("%d queued, %d of them whole", queued, whole)
	}
	cs, err := f.st.queryCollections(ctx, `SELECT `+collectionCols+` FROM collections WHERE state = 'queued'`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		go func() { _, err := f.st.processCollection(ctx, c.ID, now); errs <- err }()
	}
	for range cs {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := f.count(t, `SELECT COUNT(*) FROM collections WHERE state = 'queued'`); n != 0 {
		t.Errorf("%d still queued", n)
	}
}

func TestBeginsInADay(t *testing.T) {
	f, pass := clocked(t)
	begin := func() error {
		_, err := f.st.beginCollection(t.Context(), wire.Begin{Cluster: "gcn", StartedAt: f.s.now()}, "t", f.s.now())
		return err
	}
	for range maxBegun {
		if err := begin(); err != nil {
			t.Fatal(err)
		}
	}
	if err := begin(); !errors.Is(err, errBusy) {
		t.Errorf("one more: %v", err)
	}
	pass(25 * time.Hour)
	if err := begin(); err != nil {
		t.Errorf("the next day: %v", err)
	}
}

// The largest collection taken is stored; run in a container, it shows the worker's memory limit
// is enough (docker-compose.yml, deploy/k8s.yaml).
func TestLargestCollection(t *testing.T) {
	f := newFixture(t, testClusters, "")
	ctx, now := t.Context(), f.s.now()
	c, err := f.st.beginCollection(ctx, wire.Begin{Cluster: "gcn", StartedAt: now}, "t", now)
	if err != nil {
		t.Fatal(err)
	}
	rows, parts, title := 0, 0, strings.Repeat("t", 150)
	for {
		m := img(theirs, "9", "thing")
		for i := range 2998 {
			v := vuln(fmt.Sprintf("CVE-2026-%d", 10000+rows+i), "high", "2")
			v.Title = title
			m.Image.Vulns = append(m.Image.Vulns, v)
		}
		p := wire.Part{Items: []wire.Item{m}}
		if err := p.Check(); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(p)
		if err = f.st.addPart(ctx, c.ID, parts+1, body, p.Rows()); err != nil {
			break
		}
		parts, rows = parts+1, rows+p.Rows()
	}
	if !errors.Is(err, errTooBig) || rows != maxRows {
		t.Fatalf("%d rows, then %v", rows, err)
	}
	if err := f.st.finishCollection(ctx, c.ID, wire.Finish{Parts: parts, Sources: map[string]wire.Source{wire.Vuln: {OK: true, Reports: 1}}}, now); err != nil {
		t.Fatal(err)
	}
	if c, err = f.st.processCollection(ctx, c.ID, now); err != nil || c.Open != parts*2998 {
		t.Errorf("%v: %d open", err, c.Open)
	}
}

func TestFindingURL(t *testing.T) {
	for ident, linked := range map[string]bool{"CVE-2026-12345": true, "GHSA-jfh8-c2jp-5v3q": true, "GHSA-x/../../evil/repo": false,
		"CVE-/../../x": false, "CVE-2026-1234?x": false, "SUSE-SU-2026:1": false, "javascript:alert(1)": false} {
		if got := (finding{Kind: wire.Vuln, Ident: ident}).URL(); (got != "") != linked {
			t.Errorf("%s: %q", ident, got)
		}
	}
}

// A begin that arrives while the finish of the open collection is being written waits for it, and
// takes no part of what is then queued.
func TestBeginDuringFinish(t *testing.T) {
	f := newFixture(t, testClusters, "")
	ctx, now := t.Context(), f.s.now()
	b := wire.Begin{Cluster: "gcn", StartedAt: now}
	a, err := f.st.beginCollection(ctx, b, "t", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.addPart(ctx, a.ID, 1, []byte(`{"items":[]}`), 0); err != nil {
		t.Fatal(err)
	}
	tx, err := f.st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(f.st.q(`UPDATE collections SET state = 'queued', parts = 1 WHERE id = ?`), a.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() { _, err := f.st.beginCollection(ctx, b, "t", now); done <- err }()
	time.Sleep(300 * time.Millisecond) // the begin reaches the row held above
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c, _ := f.st.collection(ctx, a.ID); c.State != colQueued || f.count(t, `SELECT COUNT(*) FROM parts`) != 1 {
		t.Errorf("%s, with %d parts", c.State, f.count(t, `SELECT COUNT(*) FROM parts`))
	}
}

// A small body that lists a lot is refused before it takes a hundred times its size.
func TestBodyThatListsTooMuch(t *testing.T) {
	f := newFixture(t, testClusters, "")
	c, err := f.st.beginCollection(t.Context(), wire.Begin{Cluster: "gcn", StartedAt: f.s.now()}, "t", f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	tok := f.token(t, scopeCollect, clusterScope("gcn"))
	path := fmt.Sprintf("/api/v1/collections/%d/items?part=1", c.ID)
	for body, want := range map[string]int{
		`{"items":[` + strings.Repeat("{},", 300_000) + `{}]}`:                               413,
		`{"items":[{"image":{"vulns":[` + strings.Repeat("null,", 200_000) + `null]}}]}`:     413,
		`{"items":[{"image":{"os":"\\\"` + strings.Repeat(",", 100_000) + `","vulns":[]}}]}`: 422, // text, not a list
	} {
		if res, b := f.api("POST", path, tok, body); res.StatusCode != want {
			t.Errorf("%.40s: %d %s, want %d", body, res.StatusCode, b, want)
		}
	}
}

// What a cluster keeps is bounded: one more collection is refused whole, for good.
func TestClusterFull(t *testing.T) {
	f := newFixture(t, testClusters, "")
	f.store(t, day(), nil)
	tx, err := f.st.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.st.q(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
  INSERT INTO findings (cluster, key, kind, severity, resource, ident, first_seen, last_seen, opened_in, gone_at)
  SELECT 'gcn', 'k' || i, 'VULN', 'low', 'r', 'x', (SELECT MIN(first_seen) FROM findings), (SELECT MIN(first_seen) FROM findings), 1, (SELECT MIN(first_seen) FROM findings) FROM n`), maxStored-8); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if c := f.store(t, day(), nil); c.State != colComplete {
		t.Fatalf("at the limit: %+v", c)
	}
	id := f.deliver(t, append(day(), checks(wire.Config, "other", "KSV001")), nil)
	if _, err := f.st.processCollection(t.Context(), id, f.s.now()); !errors.Is(err, errFull) {
		t.Errorf("past it: %v", err)
	}
	if n := f.count(t, `SELECT COUNT(*) FROM findings`); n != maxStored {
		t.Errorf("%d stored", n)
	}
}

// A collection read earlier but begun later (a slow collector) does not undo the newer reading,
// and brings only what that one did not read.
func TestReadEarlierBegunLater(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(oneDay)
	early := f.s.now()
	pass(time.Hour)
	want(t, "the later reading", f.store(t, append(day(), checks(wire.Config, "other", "KSV001"), checks(wire.RBAC, "x", "KSV9")), []string{wire.RBAC}), 1, 0)
	pass(-time.Hour)
	if !f.s.now().Equal(early) {
		t.Fatal("clock")
	}
	c := f.store(t, append(day(), checks(wire.RBAC, "x", "KSV9")), nil)
	want(t, "the earlier one", c, 1, 0)
	if c.State != colPartial || !slices.Equal(c.Missing(), []string{wire.Vuln, wire.Secret, wire.Config, wire.Node, wire.Compliance}) {
		t.Errorf("%s, missing %v", c.State, c.Missing())
	}
	kept, err := f.st.collection(t.Context(), c.ID)
	if err != nil || len(kept.Missing()) != 5 {
		t.Errorf("stored: %v %v", err, kept.Missing())
	}
}

// Two tags of one workload, one updated and the other not read: which one was replaced is not
// known, so nothing is over yet.
func TestUpdateWithATagNotRead(t *testing.T) {
	f, pass := clocked(t)
	extra := img(ours, "init", "app", vuln("CVE-2026-7", "critical", ""))
	f.store(t, append(day(), extra), nil)
	pass(oneDay)
	next := day()
	next[0] = img(ours, "2", "app", vuln("CVE-2026-1", "critical", "2"), vuln("CVE-2026-2", "high", ""))
	want(t, "updated, init not read", f.store(t, next, nil), 0, 0)
	pass(oneDay)
	want(t, "both read", f.store(t, append(next, extra), nil), 0, 0)
}

// Listing fewer severities fixes nothing, and listing them again is no news; also when the first
// collection with the new list did not read the vulnerabilities.
func TestListingNarrowed(t *testing.T) {
	f, pass := clocked(t)
	wide, narrow := collect.Options{Severities: []string{"critical", "high"}}, collect.Options{Severities: []string{"critical"}}
	few := day()
	few[0] = img(ours, "1", "app", vuln("CVE-2026-1", "critical", "2"))
	f.store(t, day(), nil, wide)
	pass(oneDay)
	c := f.store(t, few, nil, narrow)
	want(t, "narrowed", c, 0, 0)
	if c.High != 4 { // the other kinds' stay
		t.Errorf("%d high still open", c.High)
	}
	pass(oneDay)
	want(t, "wider, not read", f.store(t, day(), []string{wire.Vuln}, wide), 0, 0)
	pass(oneDay)
	want(t, "wider", f.store(t, day(), nil, wide), 0, 0)
	pass(oneDay)
	want(t, "fixed", f.store(t, few, nil, wide), 0, 1)
}

// The severity of what is worse in a tag not read stays, and with it the ignore.
func TestSeverityOfATagNotRead(t *testing.T) {
	f, pass := clocked(t)
	two := append(day(), img(ours, "old", "legacy", vuln("CVE-2026-2", "critical", "")))
	f.store(t, two, nil)
	if _, err := f.st.db.Exec(f.st.q(`UPDATE findings SET ignored_at = ? WHERE ident = 'CVE-2026-2'`), dbTime(f.s.now())); err != nil {
		t.Fatal(err)
	}
	for _, items := range [][]wire.Item{day(), two} {
		pass(oneDay)
		f.store(t, items, nil)
		if n := f.count(t, `SELECT COUNT(*) FROM findings WHERE ident = 'CVE-2026-2' AND severity = 'critical' AND ignored_at IS NOT NULL`); n != 1 {
			t.Error("the severity or the ignore was lost")
		}
	}
}

// A finished Job's old image stays out while the running one's report is only missing.
func TestJobWhileTheRunningTagIsNotRead(t *testing.T) {
	f, pass := clocked(t)
	old := img(ours, "0", "x", vuln("CVE-2020-1", "critical", "1"))
	old.Image.Workloads = []wire.Workload{{Namespace: "apps", Kind: "CronJob", Name: "x", Job: true}}
	f.store(t, append(day(), old), nil)
	pass(oneDay)
	want(t, "the running tag not read", f.store(t, append(day()[1:], old), nil), 0, 0)
}

// What was seen again starts its silence over, whatever else changed about it.
func TestSilenceStartsOver(t *testing.T) {
	f, pass := clocked(t)
	changed := day()
	changed[0] = img(ours, "1", "app", vuln("CVE-2026-1", "critical", "3"), vuln("CVE-2026-2", "high", ""))
	f.store(t, day(), nil)
	for _, seen := range [][]wire.Item{changed, day()} {
		for range 6 {
			pass(oneDay)
			want(t, "not read", f.store(t, day()[1:], nil), 0, 0)
		}
		pass(oneDay)
		want(t, "read", f.store(t, seen, nil), 0, 0)
		if n := f.count(t, `SELECT (SELECT COUNT(*) FROM findings WHERE silent_since IS NOT NULL) + (SELECT COUNT(*) FROM images WHERE silent_since IS NOT NULL)`); n != 0 {
			t.Errorf("%d still silent", n)
		}
	}
	for range 9 {
		pass(oneDay)
		f.store(t, day()[1:], nil)
	}
	pass(oneDay)
	want(t, "back", f.store(t, day(), nil), 2, 0)
	pass(oneDay)
	want(t, "not read once more", f.store(t, day()[1:], nil), 0, 0)
}

// A kind read "in full" with no report at all closes nothing.
func TestNoReportsIsNotClean(t *testing.T) {
	f, pass := clocked(t)
	f.store(t, day(), nil)
	pass(oneDay)
	c, err := f.st.beginCollection(t.Context(), wire.Begin{Cluster: "gcn", StartedAt: f.s.now()}, "t", f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]wire.Source{}
	for _, k := range wire.Kinds {
		all[k] = wire.Source{OK: true}
	}
	if err := f.st.finishCollection(t.Context(), c.ID, wire.Finish{Sources: all}, f.s.now()); err != nil {
		t.Fatal(err)
	}
	c, err = f.st.processCollection(t.Context(), c.ID, f.s.now())
	if err != nil || c.State != colPartial || c.Gone != 0 {
		t.Errorf("%v %+v", err, c)
	}
	if n := f.count(t, `SELECT COUNT(*) FROM findings WHERE silent_since IS NOT NULL`); n != 0 {
		t.Errorf("%d silent", n)
	}
}
