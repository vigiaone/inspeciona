package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAPI is a cluster's API server with one report; "revoked" refuses its own
// token, "slow" never answers.
func fakeAPI(t *testing.T, dir, name string) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer access-"+name {
			t.Errorf("%s: %s %s with another cluster's access", name, r.Method, r.URL.Path)
		}
		switch {
		case name == "revoked":
			w.WriteHeader(http.StatusUnauthorized)
		case name == "slow":
			<-r.Context().Done()
		case strings.HasSuffix(r.URL.Path, "/vulnerabilityreports"):
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"r1","namespace":"default"},"report":{"artifact":{"repository":"library/nginx","tag":"1"}}}]}`))
		default:
			_, _ = w.Write([]byte(`{"items":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	p := filepath.Join(dir, name+".yaml")
	if err := os.WriteFile(p, []byte("current-context: x\ncontexts: [{name: x, context: {cluster: x, user: x}}]\nclusters: [{name: x, cluster: {server: '"+srv.URL+
		"', certificate-authority-data: "+ca+"}}]\nusers: [{name: x, user: {token: access-"+name+"}}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// One collector, several clusters: each is read with its own access and delivered with its own
// token, and one that can't be read does not stop the others.
func TestCollectSeveralClusters(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/collections" {
			return
		}
		body, _ := io.ReadAll(r.Body)
		var b struct{ Cluster string }
		_ = json.Unmarshal(body, &b)
		if strings.Contains(string(body), "access-") {
			t.Error("a cluster's access was sent to the panel")
		}
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, b.Cluster+" "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		_, _ = w.Write([]byte(`{"collection":{"id":1}}`))
	}))
	t.Cleanup(panel.Close)
	dir := t.TempDir()
	conf := filepath.Join(dir, "inspeciona.yaml")
	if err := os.WriteFile(conf, []byte("collect:\n  url: "+panel.URL+"\n  token_env: TEST_PANEL_TOKEN\n  clusters:\n"+
		"    - {name: one, kubeconfig: "+fakeAPI(t, dir, "one")+"}\n"+
		"    - {name: broken, kubeconfig: "+filepath.Join(dir, "missing.yaml")+"}\n"+
		"    - {name: gone, kubeconfig: "+fakeAPI(t, dir, "revoked")+"}\n"+
		"    - {name: two, kubeconfig: "+fakeAPI(t, dir, "two")+", token_env: TEST_PANEL_TOKEN_TWO}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", conf)
	t.Setenv("TEST_PANEL_TOKEN", "t1")
	t.Setenv("TEST_PANEL_TOKEN_TWO", "t2")

	err := runCollect(nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cluster broken") || !strings.Contains(err.Error(), "cluster gone: nothing could be read") || strings.Contains(err.Error(), "cluster one") || strings.Contains(err.Error(), "cluster two") {
		t.Errorf("the failures are not the broken clusters' alone: %v", err)
	}
	if !slices.Equal(sent, []string{"one t1", "gone t1", "two t2"}) {
		t.Errorf("sent %v", sent)
	}
	sent = nil
	if err := runCollect([]string{"--cluster", "two"}, io.Discard); err != nil || !slices.Equal(sent, []string{"two t2"}) {
		t.Errorf("--cluster two: %v, sent %v", err, sent)
	}
	sent = nil
	if err := runCollect([]string{"--cluster", "one", "--dry-run"}, io.Discard); err != nil || len(sent) != 0 {
		t.Errorf("dry run: %v, sent %v", err, sent)
	}
	for _, args := range [][]string{{"--cluster", "three"}, {"--from", dir}} {
		if err := runCollect(args, io.Discard); err == nil || len(sent) != 0 {
			t.Errorf("%v: %v, sent %v", args, err, sent)
		}
	}
	// one that never answers, and one server under two names
	old := readLimit
	readLimit = 300 * time.Millisecond
	t.Cleanup(func() { readLimit = old })
	three := fakeAPI(t, dir, "three")
	b, err := os.ReadFile(three)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(three+".copy", b, 0o600); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dir, "list.yaml")
	if err := os.WriteFile(list, []byte("collect:\n  url: "+panel.URL+"\n  token_env: TEST_PANEL_TOKEN\n  clusters:\n"+
		"    - {name: slow, kubeconfig: "+fakeAPI(t, dir, "slow")+"}\n    - {name: three, kubeconfig: "+three+"}\n    - {name: again, kubeconfig: "+three+".copy}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", list)
	err = runCollect(nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cluster slow: nothing could be read") || !strings.Contains(err.Error(), "cluster again: it is the same cluster as three") ||
		strings.Contains(err.Error(), "cluster three") || !slices.Equal(sent, []string{"slow t1", "three t1"}) {
		t.Errorf("slow and repeated: %v, sent %v", err, sent)
	}
	t.Setenv(envPrefix+"_CONFIG", conf)
	t.Setenv("TEST_PANEL_TOKEN_TWO", "")
	if err := runCollect([]string{"--cluster", "two"}, io.Discard); err == nil || !strings.Contains(err.Error(), "TEST_PANEL_TOKEN_TWO") {
		t.Errorf("no token: %v", err)
	}
}

func TestCollectClustersConfig(t *testing.T) {
	const head = "collect:\n  url: https://x.example\n"
	for file, want := range map[string]string{
		head + "  token_env: T\n  cluster: a\n  clusters: [{name: b}]\n":                              "either",
		head + "  token_env: T\n  clusters: []\n":                                                     "either",
		head + "  token_env: T\n  clusters: [{name: B}]\n":                                            "clusters[0].name",
		head + "  token_env: T\n  clusters: [{name: b}, {name: b, kubeconfig: /x/../k}]\n":            "twice",
		head + "  token_env: T\n  clusters: [{name: a}, {name: b}]\n":                                 "same cluster",
		head + "  token_env: T\n  clusters: [{name: a, kubeconfig: /k}, {name: b, kubeconfig: /k}]\n": "same cluster",
		head + "  token_env: T\n  clusters: [{name: a, kubeconfig: k.yaml}]\n":                        "whole path",
		head + "  token_env: T\n  clusters: [{name: a, context: x}]\n":                                "context",
		head + "  clusters: [{name: a}]\n":                                                            "token_env",
		head + "  token_env: T\n  clusters: [{name: a}, {name: b, kubeconfig: /k, token_env: T}]\n":   "same variable",
		head + "  token_env: T\n  clusters: [{name: b, token_env: INSPECIONA_DB}]\n":                  "own variable",
		head + "  token_env: T\n  clusters: [{name: a, token: x}]\n":                                  "token",
		"collect:\n  token_env: T\n  clusters: [{name: a}]\n":                                         "collect.url",
	} {
		if _, err := parseConfig([]byte(file)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", file, err, want)
		}
	}
	c, err := parseConfig([]byte(head + "  token_env: T\n  kube_bench: {namespace: sec, container: kb}\n  clusters:\n    - {name: here}\n" +
		"    - {name: a, kubeconfig: /k, context: a}\n    - {name: b, kubeconfig: /k, context: b, token_env: B, kube_bench: {namespace: other}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ts := c.Collect.targets()
	if len(ts) != 3 || ts[0].Kubeconfig != "" || ts[1].TokenEnv != "T" || ts[1].KubeBench.Namespace != "sec" || ts[1].KubeBench.Selector != "app=kube-bench" ||
		ts[2].TokenEnv != "B" || *ts[2].KubeBench != (kubeBench{Namespace: "other", Selector: "app=kube-bench"}) {
		t.Errorf("targets: %+v", ts)
	}
	// the file as it was before 0.4.0
	c, err = parseConfig([]byte(head + "  token_env: T\n  cluster: main\n"))
	if ts := c.Collect.targets(); err != nil || len(ts) != 1 || ts[0].Name != "main" || ts[0].Kubeconfig != "" || ts[0].TokenEnv != "T" || ts[0].KubeBench.Namespace != "security" {
		t.Errorf("one cluster: %v %+v", err, ts)
	}
}
