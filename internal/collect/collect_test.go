package collect

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/kube"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// folder writes a day of reports as kube.Dir reads them: file name to lines.
func folder(t *testing.T, files map[string][]string) kube.Dir {
	t.Helper()
	dir := t.TempDir()
	for name, ls := range files {
		f, err := os.Create(filepath.Join(dir, name+".jsonl.gz"))
		if err != nil {
			t.Fatal(err)
		}
		z := gzip.NewWriter(f)
		_, _ = io.WriteString(z, strings.Join(ls, "\n"))
		if err := errors.Join(z.Close(), f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return kube.Dir(dir)
}

func meta(name, kind, resource, created string) string {
	return `"metadata":{"name":"` + name + `","namespace":"apps","creationTimestamp":"` + created + `","labels":{"trivy-operator.resource.kind":"` + kind +
		`","trivy-operator.resource.name":"` + resource + `","trivy-operator.resource.namespace":"apps"}}`
}

const (
	artifact = `"registry":{"server":"r.example"},"artifact":{"repository":"app","tag":"1"}`
	d1, d2   = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
)

func read(t *testing.T, files map[string][]string) (Result, map[string][]wire.Item) {
	res := Read(t.Context(), folder(t, files), Options{Severities: []string{"critical"}, UnknownScore: 9})
	by := map[string][]wire.Item{}
	for _, it := range res.Items {
		switch {
		case it.Image != nil:
			by[wire.Vuln] = append(by[wire.Vuln], it)
		case it.Secrets != nil:
			by[wire.Secret] = append(by[wire.Secret], it)
		case it.Resource != nil:
			by[it.Resource.Kind] = append(by[it.Resource.Kind], it)
		case it.Benchmark.Node != "":
			by[wire.Node] = append(by[wire.Node], it)
		default:
			by[wire.Compliance] = append(by[wire.Compliance], it)
		}
	}
	if err := (wire.Part{Items: append(res.Items, wire.Item{Secrets: &wire.Secrets{Repo: "x"}})}).Check(); err != nil {
		t.Errorf("the panel would refuse this: %v", err)
	}
	return res, by
}

func TestImages(t *testing.T) {
	vulns := `"vulnerabilities":[
	  {"vulnerabilityID":"CVE-1","resource":"libc","installedVersion":"1","fixedVersion":"2","severity":"CRITICAL","packagePURL":"pkg:deb/debian/libc@1"},
	  {"vulnerabilityID":"CVE-2","resource":"mod","installedVersion":"1","severity":"MEDIUM","packagePURL":"pkg:golang/mod@1"},
	  {"vulnerabilityID":"CVE-3","resource":"mod","installedVersion":"1","severity":"UNKNOWN","score":9.8},
	  {"vulnerabilityID":"CVE-4","resource":"mod","installedVersion":"1","severity":"UNKNOWN","score":5}]`
	vulns = strings.ReplaceAll(vulns, "\n", "")
	line := func(kind, name string) string {
		return `{` + meta("x", kind, name, d1) + `,"report":{` + artifact + `,` + vulns + `}}`
	}
	res, by := read(t, map[string][]string{kube.Vulnerabilities: {line("ReplicaSet", "web-5c65d7fbf6"), line("Job", "clean-29384756"), line("Job", "velero-job-1797841997227")}})
	if len(by[wire.Vuln]) != 1 {
		t.Fatalf("the same image three times is one: %d", len(by[wire.Vuln]))
	}
	m := by[wire.Vuln][0].Image
	if m.Repo != "r.example/app" || m.Counts != (wire.Counts{Critical: 1, Medium: 1, Unknown: 2}) || len(m.Vulns) != 2 || !m.Vulns[0].OS || m.Vulns[1].ID != "CVE-3" {
		t.Errorf("image: %+v", m)
	}
	want := []wire.Workload{{Namespace: "apps", Kind: "CronJob", Name: "clean", Job: true}, {Namespace: "apps", Kind: "Deployment", Name: "web"}, {Namespace: "apps", Kind: "Job", Name: "velero-job", Job: true}}
	if len(m.Workloads) != 3 || m.Workloads[0] != want[0] || m.Workloads[1] != want[1] || m.Workloads[2] != want[2] {
		t.Errorf("workloads: %+v", m.Workloads)
	}
	if s := res.Sources[wire.Vuln]; !s.OK || s.Reports != 3 || s.Totals.Critical != 3 {
		t.Errorf("source: %+v", s)
	}
	// what was not there is a problem, never a clean cluster
	if len(res.Problems) != 5 || res.Sources[wire.Secret].OK {
		t.Errorf("problems: %v", res.Problems)
	}
}

// A Deployment's old ReplicaSets keep their reports: only the latest counts.
func TestOldRevisions(t *testing.T) {
	check := func(rs, created, success string) string {
		return `{` + meta("replicaset-"+rs, "ReplicaSet", rs, created) + `,"report":{"checks":[{"checkID":"K1","severity":"HIGH","title":"root","success":` + success + `}]}}`
	}
	secret := func(rs, created, rows string) string {
		return `{` + meta("s-"+rs, "ReplicaSet", rs, created) + `,"report":{` + artifact + `,"secrets":[` + rows + `]}}`
	}
	res, by := read(t, map[string][]string{
		kube.ConfigAudit: {check("web-5c65d7fbf6", d1, "false"), check("web-7c496b474c", d2, "true")},
		kube.Secrets:     {secret("web-7c496b474c", d2, ""), secret("web-5c65d7fbf6", d1, `{"ruleID":"key","severity":"HIGH","title":"Key","target":"/k","match":"TOP-SECRET"}`)},
	})
	if rs := by[wire.Config]; len(rs) != 1 || rs[0].Resource.Path() != "apps/Deployment/web" || len(rs[0].Resource.Checks) != 0 {
		t.Errorf("config: %+v", rs)
	}
	if ss := by[wire.Secret]; len(ss) != 1 || len(ss[0].Secrets.Rows) != 0 {
		t.Errorf("secrets: %+v", ss)
	}
	if b, _ := json.Marshal(res.Items); strings.Contains(string(b), "TOP-SECRET") {
		t.Error("the text of a secret left the cluster")
	}
	if res.Sources[wire.Config].Totals.High != 1 {
		t.Error("the totals are the operator's, old revisions included")
	}
}

// Both lists of RBAC reports must be read.
func TestRBACNeedsBothLists(t *testing.T) {
	role := `{` + meta("role-a", "Role", "a", d1) + `,"report":{"checks":[]}}`
	cluster := `{"metadata":{"name":"clusterrole-1","creationTimestamp":"` + d1 + `","labels":{"trivy-operator.resource.kind":"ClusterRole"},"annotations":{"trivy-operator.resource.name":"system:node"}},"report":{"checks":[{"checkID":"K","severity":"CRITICAL","title":"t"}]}}`
	res, _ := read(t, map[string][]string{kube.RBACAssessment: {role}})
	if res.Sources[wire.RBAC].OK {
		t.Error("half of RBAC was taken as all of it")
	}
	res, by := read(t, map[string][]string{kube.RBACAssessment: {role}, kube.ClusterRBAC: {cluster}})
	if !res.Sources[wire.RBAC].OK || len(by[wire.RBAC]) != 2 || by[wire.RBAC][0].Resource.Path() != "ClusterRole/system:node" {
		t.Errorf("%v %+v", res.Problems, by[wire.RBAC])
	}
}

func TestBenchmarks(t *testing.T) {
	_, by := read(t, map[string][]string{
		kube.Compliance: {`{"metadata":{"name":"cis"},"status":{"summary":{"passCount":8,"failCount":1},"summaryReport":{"controlCheck":[{"id":"1.1","name":"n","severity":"HIGH","totalFail":2},{"id":"1.2","name":"n","severity":"LOW","totalFail":0}]}}}`},
		"kube-bench":    {`{"node":"n1","run":"` + d1 + `","Totals":{"total_pass":3,"total_fail":1,"total_warn":1},"checks":[{"id":"4.1","status":"FAIL","desc":"d"},{"id":"4.2","status":"WARN","desc":"d"}]}`},
	})
	if b := by[wire.Compliance][0].Benchmark; b.Pass != 8 || b.Fail != 1 || len(b.Controls) != 1 {
		t.Errorf("compliance: %+v", b)
	}
	if b := by[wire.Node][0].Benchmark; b.Pass != 3 || b.Fail != 1 || b.Warn != 1 || len(b.Controls) != 2 || b.Controls[0].Severity != "high" || !b.Controls[1].Warn {
		t.Errorf("node: %+v", b)
	}
	// one report with no result yet: the source is not read in full
	res, _ := read(t, map[string][]string{kube.Compliance: {`{"metadata":{"name":"cis"},"status":{}}`}})
	if res.Sources[wire.Compliance].OK {
		t.Error("a report without a result was counted")
	}
}

func TestPartsFit(t *testing.T) {
	var items []wire.Item
	for range 50 {
		items = append(items, wire.Item{Secrets: &wire.Secrets{Repo: strings.Repeat("r", 100), Rows: []wire.SecretRow{}}})
	}
	parts, err := Parts(items, 1000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, b := range parts {
		var p wire.Part
		if err := json.Unmarshal(b, &p); err != nil || len(b) > 1000 {
			t.Fatalf("%d bytes: %v", len(b), err)
		}
		n += len(p.Items)
	}
	if n != 50 || len(parts) < 5 {
		t.Errorf("%d items in %d parts", n, len(parts))
	}
}

// The sender tries again on a 5xx, not on a 4xx, and takes the token to no other address.
func TestSender(t *testing.T) {
	var calls, stolen int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen++ }))
	defer other.Close()
	mode := "flaky"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case mode == "refuse":
			w.WriteHeader(http.StatusForbidden)
		case mode == "redirect":
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		case calls == 1:
			w.WriteHeader(http.StatusBadGateway)
		default:
			_, _ = io.WriteString(w, `{"collection":{"id":7}}`)
		}
	}))
	defer srv.Close()
	s := &Sender{URL: srv.URL, Token: "t", Wait: time.Millisecond}
	res := Result{Items: []wire.Item{{Secrets: &wire.Secrets{Repo: "a"}}}}
	if id, parts, err := s.Send(context.Background(), "c", time.Now(), Options{}, res); err != nil || id != 7 || parts != 1 || calls != 4 {
		t.Errorf("flaky: %d %d %v, %d calls", id, parts, err, calls)
	}
	for _, m := range []string{"refuse", "redirect"} {
		mode, calls = m, 0
		if _, _, err := s.Send(context.Background(), "c", time.Now(), Options{}, res); err == nil || calls != 1 || stolen != 0 {
			t.Errorf("%s: %v, %d calls, %d at the other address", m, err, calls, stolen)
		}
	}
}

func TestTagOfPinnedImages(t *testing.T) {
	d := "sha256:0123456789abcdef"
	for tag, want := range map[string]string{"1.2": "1.2", "friendica:2026.05": "2026.05", "org/app": "@sha256:0123456789ab", "": "@sha256:0123456789ab"} {
		if got := tagOf(tag, d); got != want {
			t.Errorf("%q: %q, want %q", tag, got, want)
		}
	}
}

// One odd value stops nobody's delivery, and stays the same finding every day.
func TestOddNames(t *testing.T) {
	long := strings.Repeat("9", 500)
	line := `{` + meta("x", "ReplicaSet", "web-5c65d7fbf6", d1) + `,"report":{` + artifact + `,"vulnerabilities":[
	  {"vulnerabilityID":"CVE-1","resource":"` + long + `a","installedVersion":"` + long + `","fixedVersion":"1\u0007","severity":"CRITICAL"},
	  {"vulnerabilityID":"CVE-1","resource":"` + long + `b","installedVersion":"1","severity":"CRITICAL"},
	  {"vulnerabilityID":"","resource":"c","installedVersion":"1","severity":"CRITICAL"}]}}`
	in := map[string][]string{kube.Vulnerabilities: {strings.ReplaceAll(line, "\n", "")}}
	res, by := read(t, in)
	if !res.Sources[wire.Vuln].OK {
		t.Fatalf("%v", res.Problems)
	}
	vs := by[wire.Vuln][0].Image.Vulns
	if err := (wire.Part{Items: by[wire.Vuln]}).Check(); err != nil || len(vs) != 3 || vs[0].Package == vs[1].Package || vs[2].ID != "?" || len(vs[0].Version) > wire.MaxName {
		t.Errorf("%v %+v", err, vs)
	}
	if _, again := read(t, in); again[wire.Vuln][0].Image.Vulns[0].Package != vs[0].Package {
		t.Error("another name the next time")
	}
}

// An empty result is a source that was not read, never a clean node or a passed benchmark.
func TestEmptyBenchmarks(t *testing.T) {
	for _, l := range []string{`{"node":"n1"}`, `{"node":"n1","Totals":{"total_pass":3,"total_fail":2},"checks":[]}`} {
		if res, _ := read(t, map[string][]string{"kube-bench": {l}}); res.Sources[wire.Node].OK {
			t.Errorf("taken: %s", l)
		}
	}
	for _, s := range []string{`{"summary":{"passCount":20,"failCount":7}}`, `{"summary":{}}`} {
		if res, _ := read(t, map[string][]string{kube.Compliance: {`{"metadata":{"name":"cis"},"status":` + s + `}`}}); res.Sources[wire.Compliance].OK {
			t.Errorf("taken: %s", s)
		}
	}
}

// Images follow the current revision too; a report that names no object stands on its own.
func TestOldRevisionsOfImages(t *testing.T) {
	line := func(rs, created, tag string) string {
		return `{` + meta("v-"+rs, "ReplicaSet", rs, created) + `,"report":{` + strings.Replace(artifact, `"tag":"1"`, `"tag":"`+tag+`"`, 1) + `,"vulnerabilities":[]}}`
	}
	bare := func(name, tag string) string {
		return `{"metadata":{"name":"` + name + `","namespace":"apps","creationTimestamp":"` + d1 + `"},"report":{"artifact":{"repository":"bare","tag":"` + tag + `"},"vulnerabilities":[]}}`
	}
	_, by := read(t, map[string][]string{kube.Vulnerabilities: {line("web-5c65d7fbf6", d1, "1"), line("web-7c496b474c", d2, "2"), bare("a", "8"), bare("b", "9")}})
	tags := []string{}
	for _, it := range by[wire.Vuln] {
		tags = append(tags, it.Image.Tag)
	}
	if strings.Join(tags, " ") != "8 9 2" {
		t.Errorf("tags: %v", tags)
	}
}

// Failures counted and not all named: the unnamed ones would look fixed.
func TestFailuresNotNamed(t *testing.T) {
	for _, l := range []string{`"total_pass":1,"total_fail":2},"checks":[{"id":"1","status":"FAIL"}]`, `"total_pass":1,"total_warn":1},"checks":[]`} {
		if res, _ := read(t, map[string][]string{"kube-bench": {`{"node":"n1","Totals":{` + l + `}`}}); res.Sources[wire.Node].OK {
			t.Errorf("taken: %s", l)
		}
	}
	l := `{"metadata":{"name":"cis"},"status":{"summary":{"passCount":1,"failCount":2},"summaryReport":{"controlCheck":[{"id":"1","severity":"HIGH","totalFail":1}]}}}`
	if res, _ := read(t, map[string][]string{kube.Compliance: {l}}); res.Sources[wire.Compliance].OK {
		t.Error("one control named of two")
	}
}

// What the panel would refuse even so stops its own kind only.
func TestRefusedItemIsItsKindsProblem(t *testing.T) {
	var ls []string
	for i := range wire.MaxRows + 1 {
		ls = append(ls, `{`+meta(fmt.Sprintf("v%d", i), "Pod", fmt.Sprintf("p%d", i), d1)+`,"report":{`+artifact+`,"vulnerabilities":[]}}`)
	}
	res, by := read(t, map[string][]string{kube.Vulnerabilities: ls, kube.ConfigAudit: {`{` + meta("c", "Pod", "p", d1) + `,"report":{"checks":[]}}`}})
	if res.Sources[wire.Vuln].OK || len(by[wire.Vuln]) != 0 || !res.Sources[wire.Config].OK {
		t.Errorf("%v", res.Problems)
	}
}
