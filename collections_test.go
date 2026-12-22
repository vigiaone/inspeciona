package main

import (
	"context"
	"errors"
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
		{Secrets: &wire.Secrets{Repo: theirs, Rows: []wire.SecretRow{{Rule: "private-key", Severity: "high", Title: "Key", Target: "/etc/key"}}}},
		checks(wire.Config, "app", "KSV001"), checks(wire.Config, "thing"), checks(wire.Config, "huge"),
		checks(wire.RBAC, "role", "KSV041"),
		{Benchmark: &wire.Benchmark{Name: "cis", RunAt: time.Unix(1e9, 0), Pass: 9, Fail: 1, Controls: []wire.ControlRow{{ID: "1.1", Severity: "high", Title: "c"}}}},
		{Benchmark: &wire.Benchmark{Name: "kube-bench", Node: "n1", RunAt: time.Unix(1e9, 0), Pass: 9, Warn: 1, Controls: []wire.ControlRow{{ID: "4.1", Severity: "low", Title: "w", Warn: true}}}},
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
	pass(8 * oneDay)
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
	if err := f.st.addPart(t.Context(), a.ID, 1, []byte(`{}`)); err != errState {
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
		if err := f.st.addPart(ctx, c.ID, part+1, big); !errors.Is(err, want) {
			t.Errorf("part %d: %v, want %v", part+1, err, want)
		}
	}
	if err := f.st.addPart(ctx, c.ID, 2, big); err != nil {
		t.Errorf("the same part again counts once: %v", err)
	}
	for range maxQueued {
		c := begin()
		if err := f.st.addPart(ctx, c.ID, 1, []byte(`{"items":[]}`)); err != nil {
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
		go func() { errs <- f.st.addPart(context.Background(), c.ID, part+1, body) }()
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
