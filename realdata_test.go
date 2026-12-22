package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/collect"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/kube"
)

// TestRealDays stores archived days, given as folders of .jsonl.gz reports in INSPECIONA_TEST_DAYS
// (comma-separated, oldest first), a day apart, and prints what each one changed. It is how a
// change to the rules is checked against a real cluster; skipped without the variable.
func TestRealDays(t *testing.T) {
	days := os.Getenv("INSPECIONA_TEST_DAYS")
	if days == "" {
		t.Skip("INSPECIONA_TEST_DAYS is not set")
	}
	f := newFixture(t, "clusters: [{name: real}]\n", "editor")
	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	f.s.now = func() time.Time { return now }
	o := collect.Options{Severities: []string{"critical", "high"}}
	for _, dir := range strings.Split(days, ",") {
		res := collect.Read(t.Context(), kube.Dir(dir), o)
		for k, err := range res.Problems {
			t.Logf("  %s: %v", k, err)
		}
		for k, s := range res.Sources {
			t.Logf("  %-6s reports=%d totals=%+v", k, s.Reports, s.Totals)
		}
		s := &collect.Sender{URL: f.ts.URL, Token: f.token(t, scopeCollect, clusterScope("real")), Version: "test", Client: f.anon}
		id, parts, err := s.Send(t.Context(), "real", now, o, res)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c, err := f.st.processCollection(t.Context(), id, now)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: items=%d parts=%d stored in %s: %s; images=%d unscanned=%v counts=%v", filepath.Base(dir), len(res.Items), parts, time.Since(start).Round(time.Millisecond), c.describe(), c.Images, c.Unscanned, c.Counts)
		now = now.Add(24 * time.Hour)
	}
}
