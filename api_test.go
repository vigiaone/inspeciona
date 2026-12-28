package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// The OpenAPI document and the routes change together.
func TestAPISpec(t *testing.T) {
	f := newFixture(t, "", "")
	r := f.s.apiRoutes(http.NewServeMux())
	if d := api.CheckSpec(openapiDoc, r.Routes()); len(d) > 0 {
		t.Fatal(strings.Join(d, "\n"))
	}
	if res, body := f.get(f.anon, "/api/v1/openapi.json"); res.StatusCode != 200 || !strings.Contains(body, `"openapi"`) {
		t.Fatalf("openapi.json: %d", res.StatusCode)
	}
}

// token makes a command-line token with the given scopes.
func (f *fixture) token(t *testing.T, scopes ...string) string {
	t.Helper()
	tok, _, err := f.s.tokens.CreateScoped("script", "test", time.Hour, scopes)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestAPIReads: every list answers in the family's shape, refuses a bad parameter, and a
// signed-in session reads but never writes.
func TestAPIReads(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	seedCluster(t, f)
	reader := f.token(t)
	for path, name := range map[string]string{"groups": "groups", "problems": "problems", "findings": "findings", "images": "images", "benchmarks": "benchmarks", "collections": "collections", "exceptions": "exceptions"} {
		if res, _ := f.api("GET", "/api/v1/"+path, "", ""); res.StatusCode != 401 {
			t.Errorf("%s without a token: %d", path, res.StatusCode)
		}
		res, body := f.api("GET", "/api/v1/"+path+"?limit=2", reader, "")
		var l map[string]any
		if err := json.Unmarshal([]byte(body), &l); err != nil || res.StatusCode != 200 || l["limit"] != 2.0 || l["version"] != version {
			t.Errorf("%s: %d %s", path, res.StatusCode, body)
		} else if _, ok := l[name].([]any); !ok {
			t.Errorf("%s: no list", path)
		}
		if res, _ := f.api("GET", "/api/v1/"+path+"?limit=500", reader, ""); res.StatusCode != 400 {
			t.Errorf("%s limit 500: %d", path, res.StatusCode)
		}
	}
	for _, q := range []string{"findings?state=x", "findings?kind=x", "findings?severity=x", "findings?cluster=x", "groups?kind=x", "groups?list=x", "groups?cluster=x", "problems?kind=x", "problems?severity=x", "images?list=x", "collections?cluster=x", "nope"} {
		if res, _ := f.api("GET", "/api/v1/"+q, reader, ""); res.StatusCode != 400 && res.StatusCode != 404 {
			t.Errorf("%s: %d", q, res.StatusCode)
		}
	}
	res, body := f.api("GET", "/api/v1/summary", reader, "")
	if res.StatusCode != 200 || !strings.Contains(body, `"name": "gcn"`) || !strings.Contains(body, `"to_rebuild": 1`) {
		t.Fatalf("summary: %d %s", res.StatusCode, body)
	}

	// ignoring takes its scope: not a read token, not the collector's, not a session
	fs, _, _ := f.st.findings(t.Context(), findingFilter{}, 1, 0)
	path := "/api/v1/findings/" + itoa(fs[0].ID) + "/ignore"
	for name, tok := range map[string]string{"reader": reader, "collector": f.token(t, scopeCollect)} {
		if res, _ := f.api("POST", path, tok, ""); res.StatusCode != 403 {
			t.Errorf("%s ignored: %d", name, res.StatusCode)
		}
	}
	if res, _ := f.api("GET", "/api/v1/findings", f.token(t, scopeCollect), ""); res.StatusCode != 403 {
		t.Errorf("the collector's token read the findings: %d", res.StatusCode)
	}
	req, _ := http.NewRequest("POST", f.ts.URL+path, nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if res, _ := f.do(f.client, req); res.StatusCode != 401 && res.StatusCode != 403 {
		t.Errorf("a session wrote: %d", res.StatusCode)
	}
	w := f.token(t, scopeFindings)
	if res, body := f.api("POST", path, w, ""); res.StatusCode != 200 || !strings.Contains(body, `"state": "ignored"`) || !strings.Contains(body, "token:script") {
		t.Fatalf("ignore: %d %s", res.StatusCode, body)
	}
	if res, body := f.api("DELETE", path, w, ""); res.StatusCode != 200 || !strings.Contains(body, `"state": "open"`) {
		t.Fatalf("reopen: %d %s", res.StatusCode, body)
	}
	if res, _ := f.api("POST", "/api/v1/findings/999999/ignore", w, ""); res.StatusCode != 404 {
		t.Errorf("ignore missing: %d", res.StatusCode)
	}
}

// TestCollectAPI: the three steps refuse what breaks the contract, and never read a body for a
// token without the scope (the WAF does not inspect the parts).
func TestCollectAPI(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	w := f.token(t, scopeCollect, clusterScope("gcn"))
	post := func(path, tok, body string) (int, string) {
		res, b := f.api("POST", "/api/v1/collections"+path, tok, body)
		return res.StatusCode, b
	}
	begin := `{"schema":1,"cluster":"gcn","started_at":"` + time.Now().UTC().Format(time.RFC3339) + `","collector":"t","listed":["critical"],"unknown_score":9}`
	for name, tok := range map[string]string{"reader": f.token(t), "findings": f.token(t, scopeFindings)} {
		if c, _ := post("", tok, begin); c != 403 {
			t.Errorf("%s began: %d", name, c)
		}
		if c, _ := post("/1/items?part=1", tok, "not json"); c != 403 {
			t.Errorf("%s sent a part: %d", name, c)
		}
	}
	for body, want := range map[string]string{
		strings.Replace(begin, `"schema":1`, `"schema":2`, 1):              `"schema"`,
		strings.Replace(begin, `"critical"`, `"x"`, 1):                     `"listed"`,
		strings.Replace(begin, time.Now().UTC().Format("2006"), "2001", 1): `"started_at"`,
	} {
		if c, b := post("", w, body); c != 422 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", want, c, b)
		}
	}
	// a token delivers for its own clusters only, and one that is not in the file is unknown
	other := f.token(t, scopeCollect, clusterScope("other"))
	for name, tok := range map[string]string{"another cluster's": other, "no cluster's": f.token(t, scopeCollect)} {
		if c, b := post("", tok, begin); c != 403 {
			t.Errorf("%s token began: %d %s", name, c, b)
		}
	}
	if c, b := post("", other, strings.Replace(begin, `"gcn"`, `"other"`, 1)); c != 422 || !strings.Contains(b, `"cluster"`) {
		t.Errorf("a cluster not in the file: %d %s", c, b)
	}
	c, b := post("", w, begin)
	if c != 201 {
		t.Fatalf("begin: %d %s", c, b)
	}
	var ans struct {
		Collection apiCollection `json:"collection"`
	}
	if err := json.Unmarshal([]byte(b), &ans); err != nil {
		t.Fatal(err)
	}
	id := "/" + itoa(ans.Collection.ID)
	good := `{"items":[{"secrets":{"repo":"r.example/a","rows":[]}}]}`
	// another cluster's collection is answered like one that does not exist, before the body is read
	for _, step := range []string{"/items?part=1", "/finish"} {
		if c, _ := post(id+step, other, "not json"); c != 404 {
			t.Errorf("another cluster's token on %s: %d", step, c)
		}
	}
	for body, code := range map[string]int{
		`{"items":[]}`: 422, `{"items":[{}]}`: 422, `nope`: 400, `{"items":[],"x":1}`: 400, good + good: 400,
		`{"items":[{"secrets":{"repo":"","rows":[]}}]}`:                                                                              422,
		`{"items":[{"secrets":{"repo":"a\u0000b","rows":[]}}]}`:                                                                      422,
		`{"items":[{"secrets":{"repo":"a","rows":[{"rule":"r","severity":"huge","title":"","target":""}]}}]}`:                        422,
		`{"items":[{"secrets":{"repo":"a","rows":[]},"resource":{"kind":"RBAC","namespace":"","type":"R","name":"n","checks":[]}}]}`: 422,
		`{"items":[{"secrets":{"repo":"a","rows":[],"match":"the secret"}}]}`:                                                        400,
		`{"items":"` + strings.Repeat("x", wire.MaxPartBytes) + `"}`:                                                                 413,
	} {
		if c, b := post(id+"/items?part=1", w, body); c != code {
			t.Errorf("%.60s: %d, want %d: %.200s", body, c, code, b)
		}
	}
	for _, q := range []string{"", "?part=0", "?part=1001", "?part=x"} {
		if c, _ := post(id+"/items"+q, w, good); c != 400 {
			t.Errorf("part %q: %d", q, c)
		}
	}
	if c, _ := post("/999/items?part=1", w, good); c != 404 {
		t.Errorf("a part of nothing: %d", c)
	}
	for range 2 { // the same part twice is one part
		if c, b := post(id+"/items?part=1", w, good); c != 200 {
			t.Fatalf("part: %d %s", c, b)
		}
	}
	if c, b := post(id+"/finish", w, `{"parts":2,"sources":{}}`); c != 409 || !strings.Contains(b, "parts_missing") {
		t.Errorf("a missing part: %d %s", c, b)
	}
	if c, _ := post(id+"/finish", w, `{"parts":1,"sources":{"X":{"ok":true,"reports":1,"totals":{"critical":0,"high":0,"medium":0,"low":0,"unknown":0}}}}`); c != 422 {
		t.Errorf("an unknown source: %d", c)
	}
	for range 2 {
		c, b := post(id+"/finish", w, `{"parts":1,"sources":{}}`)
		if c != 202 {
			t.Fatalf("finish: %d %s", c, b)
		}
		if strings.Contains(b, "critical") || strings.Contains(b, "open") {
			t.Errorf("the collector is told what the panel knows: %s", b)
		}
	}
	if c, _ := post(id+"/items?part=1", w, good); c != 409 {
		t.Errorf("a part after the finish: %d", c)
	}
	if js, _ := f.st.jobs.Jobs(10); len(js) != 1 || js[0].Kind != jobProcess {
		t.Fatalf("one job: %+v", js)
	}
}

// TestAPIDocsPage: the API page shows the documentation to everyone; signed in, a person makes
// a read token there that reads the API and never writes (goweb decision 0014).
func TestAPIDocsPage(t *testing.T) {
	f := newFixture(t, "", "editor")
	res, body := f.get(f.anon, "/api-docs")
	if res.StatusCode != 200 || strings.Contains(body, "<form method") {
		t.Fatalf("signed out: %d", res.StatusCode)
	}
	d, err := api.ReadDocs(openapiDoc)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range d.Operations {
		if !strings.Contains(body, string(apidocs.Path(o.Path))) {
			t.Errorf("the page misses %s %s", o.Method, o.Path)
		}
	}
	if !strings.Contains(body, `<span class="scope w">`+scopeFindings+`</span>`) {
		t.Error("the write routes show their scope")
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api-docs", strings.NewReader(url.Values{"action": {"create"}, "name": {"script"}, "days": {"7"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, body = f.do(f.client, req)
	tok := regexp.MustCompile(appName + `_[0-9a-f]{16}_[A-Za-z0-9_-]+`).FindString(body)
	if tok == "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("no token, or cacheable: %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	if res, _ := f.api("GET", "/api/v1/findings", tok, ""); res.StatusCode != 200 {
		t.Fatalf("the web token reads: %d", res.StatusCode)
	}
	if res, _ := f.api("POST", "/api/v1/collections", tok, `{}`); res.StatusCode != 403 {
		t.Fatalf("the web token wrote: %d", res.StatusCode)
	}
	toks, _ := f.s.tokens.List()
	if len(toks) != 1 || toks[0].Owner != "local:ana" || toks[0].Expires.IsZero() {
		t.Fatalf("owned and ending: %+v", toks)
	}
}
