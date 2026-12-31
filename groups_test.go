package main

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

func on(os string, it wire.Item) wire.Item { it.Image.OS = os; return it }

func pkg(name string, v wire.VulnRow) wire.VulnRow { v.Package = name; return v }

func lib(v wire.VulnRow) wire.VulnRow { v.OS = false; return v }

// shared is three images on Debian 13 with the same two CVEs, one of them in three packages; one
// of the images has a CVE of its own too, and a fourth is on Alpine.
func shared() []wire.Item {
	both := func() []wire.VulnRow {
		return []wire.VulnRow{pkg("magick", vuln("CVE-2026-1", "critical", "2")), pkg("magick-dev", vuln("CVE-2026-1", "high", "2")),
			pkg("magick-doc", vuln("CVE-2026-1", "critical", "2")), pkg("tar", vuln("CVE-2026-2", "high", ""))}
	}
	return []wire.Item{
		on("debian 13.7", img(ours, "1", "app", both()...)),
		on("debian 13.8", img(theirs, "9", "thing", append(both(), pkg("left-pad", lib(vuln("CVE-2026-3", "critical", "4"))))...)),
		on("debian 13.8", img(theirs+"-server", "9", "server", both()...)),
		on("alpine 3.24.1", img("docker.io/library/small", "1", "small", vuln("CVE-2026-9", "high", "2"))),
		{Secrets: &wire.Secrets{Repo: theirs, Tag: "9", Rows: []wire.SecretRow{{Rule: "private-key", Severity: "high", Title: "Key", Target: "/a"}, {Rule: "private-key", Severity: "high", Title: "Key", Target: "/b"}}}},
		checks(wire.Config, "app", "KSV001"), checks(wire.Config, "thing", "KSV001", "KSV002"), checks(wire.Config, "server", "KSV001"),
	}
}

func TestGroups(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	f.store(t, shared(), nil)
	own := f.s.settings().own
	solve, systems, err := f.st.groups(t.Context(), "", "", own)
	if err != nil {
		t.Fatal(err)
	}
	// every finding is in exactly one thing to solve
	_, all, _ := f.st.findings(t.Context(), findingFilter{}, 1, 0)
	n, by := 0, map[string]group{}
	for _, g := range solve {
		n += g.Findings
		by[g.Kind+" "+g.Name] = g
	}
	if n != all || len(solve) != 7 {
		t.Fatalf("%d groups hold %d findings of %d", len(solve), n, all)
	}
	if solve[0].Name != theirs || solve[0].Critical != 2 {
		t.Errorf("the worst is not first: %+v", solve[0])
	}
	if g := by["VULN "+theirs]; g.Problems != 3 || g.High != 1 || g.Fixable != 2 || g.Findings != 5 || g.Resources != 1 || g.Action() != "act_update" {
		t.Errorf("an image: %+v", g)
	}
	if g := by["VULN "+ours]; !g.Own || g.Action() != "act_rebuild" || !slices.Equal(g.Workloads, []string{"apps/Deployment/app"}) {
		t.Errorf("our image: %+v", g)
	}
	if g := by["SECRET "+theirs]; g.Problems != 1 || g.Findings != 2 || g.Action() != "act_secret" {
		t.Errorf("a secret: %+v", g)
	}
	if g := by["CONFIG KSV001"]; g.Resources != 3 || g.Problems != 1 || g.Title != "runs as root" || g.Action() != "" {
		t.Errorf("a rule: %+v", g)
	}
	// Debian 13.7 and 13.8 are one system; what is not a system package, and a system of one image, are not there
	if len(systems) != 1 {
		t.Fatalf("systems: %+v", systems)
	}
	if g := systems[0]; g.Name != "debian 13" || g.Resources != 3 || g.Problems != 2 || g.Findings != 12 || g.Critical != 1 || g.Fixable != 1 || len(g.Workloads) != 3 ||
		!slices.Equal(g.Versions, []string{"debian 13.7", "debian 13.8"}) {
		t.Errorf("the shared system: %+v", g)
	}

	ps, err := f.st.problems(t.Context(), findingFilter{Kind: wire.Vuln}, "debian 13")
	if err != nil || len(ps) != 2 || ps[0].Ident != "CVE-2026-1" || ps[0].Severity != "critical" || len(ps[0].Packages) != 3 || len(ps[0].Resources) != 3 || ps[0].Findings != 9 {
		t.Fatalf("the system's problems: %+v %v", ps, err)
	}
	// exactly this image, not the one whose name begins the same
	if ps, _ := f.st.problems(t.Context(), findingFilter{Kind: wire.Vuln, Resource: theirs}, ""); len(ps) != 3 || len(ps[0].Resources) != 1 {
		t.Errorf("one image's problems: %+v", ps)
	}

	// an exception or an ignored finding is not there to solve
	if _, err := f.st.addException(t.Context(), exception{Kind: wire.Config, Ident: "KSV001", Reason: "known", CreatedBy: "ana"}, f.s.now()); err != nil {
		t.Fatal(err)
	}
	if solve, _, _ := f.st.groups(t.Context(), "", wire.Config, own); len(solve) != 1 || solve[0].Name != "KSV002" {
		t.Errorf("after the exception: %+v", solve)
	}
}

func TestBaseRelease(t *testing.T) {
	for in, want := range map[string]string{"debian 13.8": "debian 13", "debian 13": "debian 13", "alpine 3.24.1": "alpine 3.24", "ubuntu 24.04": "ubuntu 24.04",
		"sles 15.7": "sles 15.7", "amazon 2023.6.20241010 (Amazon Linux)": "amazon 2023", "redhat 9.4": "redhat 9", "scratch": "scratch", "": ""} {
		if got := baseRelease(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestGroupPages(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	f.store(t, shared(), nil)
	has := func(path string, wants ...string) string {
		t.Helper()
		res, body := f.get(f.client, path)
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s misses %q", path, w)
			}
		}
		return body
	}
	has("/", `href="/groups?cluster=gcn">7</a>`)
	has("/groups", "debian 13", "debian 13.7, debian 13.8", "KSV001", "/exceptions?cluster=gcn&amp;kind=CONFIG&amp;ident=KSV001")
	if body := has("/groups?kind=CONFIG", "KSV001"); strings.Contains(body, theirs) {
		t.Error("the kind does not filter")
	}
	if body := has("/problems?resource="+url.QueryEscape(theirs), "CVE-2026-3", "magick, magick-dev, magick-doc"); strings.Contains(body, "CVE-2026-9") {
		t.Error("another image's CVE")
	}
	if body := has("/problems?system=debian+13&fixable=1", "CVE-2026-1", theirs+"-server"); strings.Contains(body, "CVE-2026-2") || strings.Contains(body, "CVE-2026-3") {
		t.Error("the system lists what is not its own, or has no fix")
	}
	if body := has("/findings?resource="+url.QueryEscape(theirs)+"&ident=CVE-2026-1", "magick-dev"); strings.Contains(body, theirs+"-server") {
		t.Error("the exact filter")
	}
	// the link fills the form in and stores nothing
	has("/exceptions?cluster=gcn&kind=CONFIG&ident=KSV001", `value="KSV001"`)
	if es, _ := f.st.exceptions(t.Context()); len(es) != 0 {
		t.Error("opening the form stored an exception")
	}
	has("/problems?resource=%22%3E%3Cscript%3Ex", "&#34;&gt;&lt;script&gt;x")

	reader := f.token(t)
	for path, want := range map[string]string{"groups": `"total": 7`, "groups?list=systems": `"by": "system"`, "problems?system=debian+13": `"total": 2`, "problems?ident=CVE-2026-9": `"total": 1`, "summary": `"critical": 3`} {
		if res, body := f.api("GET", "/api/v1/"+path, reader, ""); res.StatusCode != 200 || !strings.Contains(body, want) {
			t.Errorf("%s: %d misses %s\n%.600s", path, res.StatusCode, want, body)
		}
	}
}

// TestGroupsRetiredCluster: a rule of a cluster that left the file never opens an exception form
// for every cluster.
func TestGroupsRetiredCluster(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	f.store(t, shared(), nil)
	if _, err := f.st.db.ExecContext(t.Context(), `UPDATE findings SET cluster = 'old'`); err != nil {
		t.Fatal(err)
	}
	if _, body := f.get(f.client, "/groups"); !strings.Contains(body, "KSV001") || strings.Contains(body, "/exceptions?cluster=old") {
		t.Error("the retired cluster's rule links to an exception")
	}
	if _, body := f.get(f.client, "/exceptions?cluster=old&kind=CONFIG&ident=KSV001"); strings.Contains(body, "KSV001") {
		t.Error("the form was filled in for every cluster")
	}
}

// TestGroupsLarge: many packages of one CVE, in images with many tags, stay quick, and the API's
// lists stay short.
func TestGroupsLarge(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	tx, err := f.st.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	at := dbTime(f.s.now())
	for i := range 20000 {
		if _, err := tx.ExecContext(t.Context(), f.st.q(`INSERT INTO findings (cluster, key, kind, severity, resource, ident, package, os_package, first_seen, last_seen, opened_in) VALUES ('gcn', ?, 'VULN', 'high', ?, 'CVE-2026-1', ?, 1, ?, ?, 1)`),
			itoa(int64(i)), "img"+itoa(int64(i%2)), "p"+itoa(int64(i)), at, at); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2000 {
		if _, err := tx.ExecContext(t.Context(), f.st.q(`INSERT INTO images (cluster, repo, tag, os, workloads, first_seen, last_seen) VALUES ('gcn', ?, ?, ?, ?, ?, ?)`),
			"img"+itoa(int64(i%2)), itoa(int64(i)), "debian 13."+itoa(int64(i)), "ns/Deployment/w"+itoa(int64(i)), at, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	solve, systems, err := f.st.groups(t.Context(), "", "", nil)
	if err != nil || len(solve) != 2 || len(systems) != 1 || systems[0].Findings != 20000 || len(systems[0].Versions) != 2000 {
		t.Fatalf("%d groups, %d systems, %v", len(solve), len(systems), err)
	}
	ps, err := f.st.problems(t.Context(), findingFilter{}, "debian 13")
	if err != nil || len(ps) != 1 || len(ps[0].Packages) != 20000 {
		t.Fatalf("%d problems, %v", len(ps), err)
	}
	if d := time.Since(start); d > raceSlow*5*time.Second {
		t.Errorf("gathering took %s", d)
	}
	if _, body := f.api("GET", "/api/v1/problems", f.token(t), ""); !strings.Contains(body, `"packages_total": 20000`) || strings.Count(body, `"p1`) > maxNames {
		t.Errorf("the packages were not cut: %d bytes", len(body))
	}
}
