package kube

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func cluster(t *testing.T, h http.HandlerFunc) *Cluster {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Cluster{URL: srv.URL, Client: srv.Client(), Namespace: "security", Selector: "app=kube-bench", Container: "kb"}
}

func TestEachReadsEveryPage(t *testing.T) {
	expired := false
	c := cluster(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != http.MethodGet:
			t.Errorf("%s", r.Method)
		case r.URL.Query().Get("continue") == "":
			_, _ = w.Write([]byte(`{"metadata":{"continue":"more"},"items":[{"metadata":{"name":"a"}}]}`))
		case expired:
			w.WriteHeader(http.StatusGone)
		default:
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"b"}}]}`))
		}
	})
	var names []string
	add := func(r Report) error { names = append(names, r.Metadata.Name); return nil }
	if err := c.Each(t.Context(), Vulnerabilities, add); err != nil || strings.Join(names, "") != "ab" {
		t.Fatalf("%v %v", names, err)
	}
	expired = true
	if err := c.Each(t.Context(), Vulnerabilities, add); err == nil {
		t.Error("half a list was taken for a whole one")
	}
	endless := cluster(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"metadata":{"continue":"same"},"items":[]}`))
	})
	if err := endless.Each(t.Context(), Vulnerabilities, add); err == nil {
		t.Error("a list that does not end was taken")
	}
}

func TestBenchmarksTakeTheNewestFinishedPod(t *testing.T) {
	pod := func(name, node, phase, at string) string {
		return `{"metadata":{"name":"` + name + `","labels":{"node":"` + node + `"},"creationTimestamp":"` + at + `"},"status":{"phase":"` + phase + `"}}`
	}
	log := "a warning first\n" + `{"Totals":{"total_pass":5,"total_fail":1},"Controls":[{"tests":[{"results":[{"test_number":"1.1","status":"FAIL","test_desc":"d"}]}]}]}`
	c := cluster(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/security/pods":
			_, _ = w.Write([]byte(`{"items":[` + strings.Join([]string{pod("old", "n1", "Succeeded", "2026-12-01T00:00:00Z"), pod("new", "n1", "Succeeded", "2026-12-08T00:00:00Z"),
				pod("running", "n1", "Running", "2026-12-09T00:00:00Z")}, ",") + `]}`))
		case "/api/v1/namespaces/security/pods/new/log":
			if r.URL.Query().Get("container") != "kb" {
				t.Error("the container is not named")
			}
			_, _ = w.Write([]byte(log))
		default:
			t.Errorf("asked for %s", r.URL.Path)
		}
	})
	bs, err := c.Benchmarks(t.Context())
	if err != nil || len(bs) != 1 || bs[0].Node != "n1" || bs[0].Totals.Pass != 5 || bs[0].Controls[0].Tests[0].Results[0].ID != "1.1" || bs[0].Run.Day() != 8 {
		t.Fatalf("%v %+v", err, bs)
	}
	log = "it crashed"
	if _, err := c.Benchmarks(t.Context()); err == nil {
		t.Error("a log with no result was taken")
	}
}

func TestParseLog(t *testing.T) {
	good := `{"Totals":{"total_pass":3}}`
	for log, ok := range map[string]bool{good: true, "{\"level\":\"info\"}\n" + good + "\n": true, "text\n" + good: true, `{}`: false, `{"level":"error"}`: false, "": false} {
		if b, err := parseLog([]byte(log)); (err == nil) != ok || ok && b.Totals.Pass != 3 {
			t.Errorf("%q: %v %+v", log, err, b)
		}
	}
}
