package main

import (
	"bytes"
	"context"
	"fmt"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/pgkit"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// TestSchemaGrows: a later version appends a step: the same database opens, keeps its data and
// gains the step. It runs on SQLite and, with GOWEB_TEST_BACKEND=postgres, on PostgreSQL.
func TestSchemaGrows(t *testing.T) {
	target := testDB(t, t.TempDir())
	st, err := openStore(target)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.addException(t.Context(), exception{Ident: "CVE-1", Reason: "x", CreatedBy: "t"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	sqliteSchema = append(slices.Clone(sqliteSchema), `CREATE TABLE IF NOT EXISTS later (id INTEGER)`)
	pgMigrations = append(slices.Clone(pgMigrations), pgkit.Migration{Name: "app-3", SQL: `CREATE TABLE later (id INTEGER)`})
	t.Cleanup(func() {
		sqliteSchema, pgMigrations = sqliteSchema[:len(sqliteSchema)-1], pgMigrations[:len(pgMigrations)-1]
	})
	st2, err := openStore(target)
	if err != nil {
		t.Fatalf("reopen with a new step: %v", err)
	}
	defer st2.Close()
	if _, err := st2.db.Exec(`INSERT INTO later (id) VALUES (1)`); err != nil {
		t.Fatalf("the new step did not run: %v", err)
	}
	if es, err := st2.exceptions(t.Context()); err != nil || len(es) != 1 {
		t.Fatalf("the data: %v %v", es, err)
	}
}

// TestWorker: a finished collection is a job the next tick stores; the daily upkeep gives up one
// that never finished and drops what is past retention, never the cluster's last collection.
func TestWorker(t *testing.T) {
	f := newFixture(t, testClusters, "editor")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f.s.now = func() time.Time { return now }
	w := &worker{st: f.st, cfg: f.s.cfg, now: f.s.now, logw: io.Discard}
	id := f.deliver(t, day(), nil)
	if !w.runner().TickOnce(t.Context()) {
		t.Fatal("first tick")
	}
	c, err := f.st.collection(t.Context(), id)
	if err != nil || c.State != colComplete || !c.Seed || c.Open == 0 {
		t.Fatalf("not stored: %v %+v", err, c)
	}
	res, body := f.api("GET", "/api/v1/health", f.token(t), "")
	if res.StatusCode != 200 || strings.Contains(body, "degraded") {
		t.Fatalf("health: %d %s", res.StatusCode, body)
	}
	now = now.Add(31 * time.Hour)
	if _, body := f.api("GET", "/api/v1/health", f.token(t), ""); !strings.Contains(body, "gcn: no recent collection") {
		t.Fatalf("a late cluster: %s", body)
	}
	open, err := f.st.beginCollection(t.Context(), wire.Begin{Cluster: "gcn", StartedAt: now}, "t", now)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(400 * 24 * time.Hour)
	if !w.runner().TickOnce(t.Context()) {
		t.Fatal("upkeep")
	}
	if _, err := f.st.collection(t.Context(), open.ID); err != errNotFound {
		t.Errorf("an old unfinished collection stayed: %v", err)
	}
	if _, err := f.st.collection(t.Context(), id); err != nil {
		t.Errorf("the cluster's last collection was deleted: %v", err)
	}
	if last, err := f.st.lastUpkeep(t.Context()); err != nil || !last.Equal(now) {
		t.Errorf("last upkeep: %v %v", last, err)
	}
}

// TestUserCLI: the account commands use the file's local provider (its id included), and
// deleting an account revokes the tokens it made on the web (goweb decision 0015).
func TestUserCLI(t *testing.T) {
	setSecrets(t)
	dir := t.TempDir()
	path := dir + "/" + appName + ".yaml"
	yml := "base_url: https://x.example\nauth:\n  providers:\n    - {id: team, type: local, totp_level: \"off\"}\n"
	if err := writeFile(path, yml); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", path)
	t.Setenv(envPrefix+"_DATA_DIR", dir)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runCLI(args[0], args[1:], strings.NewReader(testPassword+"\n"), &out)
		return out.String(), err
	}
	if _, err := run("user", "add", "ana", "viewer", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	cfg, _ := parseConfig([]byte(yml))
	tk := apiTokens(dir, cfg)
	if _, _, err := tk.CreateOwned("team:ana", auth.Viewer, "web", 7, []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := run("user", "delete", "ana"); err != nil {
		t.Fatal(err)
	}
	if toks, _ := tk.Owned("team:ana"); len(toks) != 0 {
		t.Fatalf("the deleted account's tokens survived: %+v", toks)
	}
	out, err := run("token", "add", "bot", "--days", "1", "--scope", scopeFindings)
	if err != nil || !strings.HasPrefix(out, appName+"_") {
		t.Fatalf("token add: %v", err)
	}
	if out, err := run("token", "list"); err != nil || !strings.Contains(out, "bot") {
		t.Fatalf("token list: %v %q", err, out)
	}
}

func writeFile(path, body string) error { return os.WriteFile(path, []byte(body), 0o600) }

// TestLostJobIsRetried: a collection whose job failed or vanished is tried again some minutes
// later, three times, and then given up.
func TestLostJobIsRetried(t *testing.T) {
	f := newFixture(t, testClusters, "")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f.s.now = func() time.Time { return now }
	id := f.deliver(t, day(), nil)
	jobsOf := func(state string) int {
		return f.count(t, `SELECT COUNT(*) FROM jobs WHERE kind = 'process' AND state = '`+state+`'`)
	}
	for try := 1; try <= 3; try++ {
		if _, err := f.st.db.Exec(f.st.q(`UPDATE jobs SET state = 'failed', finished_at = ? WHERE state = 'queued'`), dbTime(now)); err != nil {
			t.Fatal(err)
		}
		if err := f.st.retryLost(t.Context(), now.Add(time.Minute)); err != nil || jobsOf("queued") != 0 {
			t.Fatalf("too soon: %v", err)
		}
		now = now.Add(retryWait + time.Minute)
		for range 2 { // asked twice, queued once
			if err := f.st.retryLost(t.Context(), now); err != nil {
				t.Fatal(err)
			}
		}
		if want := min(1, 3-try); jobsOf("queued") != want {
			t.Fatalf("try %d: %d queued, want %d", try, jobsOf("queued"), want)
		}
	}
	if c, err := f.st.collection(t.Context(), id); err != nil || c.State != colFailed {
		t.Errorf("%v %+v", err, c)
	}
}

// TestWorkerKeepsCollections: a stopping worker finishes the one it has, a tick queues again what
// lost its job, and one that will never be readable is given up at once.
func TestWorkerKeepsCollections(t *testing.T) {
	f := newFixture(t, testClusters, "")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f.s.now = func() time.Time { return now }
	w := &worker{st: f.st, cfg: f.s.cfg, now: f.s.now, logw: io.Discard}
	state := func(id int64) string {
		c, err := f.st.collection(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return c.State + c.Error
	}
	id := f.deliver(t, day(), nil)
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, ok := w.process(stopped, &jobs.Job{Payload: fmt.Sprint(id)}, jobs.Schedule{}); !ok || state(id) != colComplete {
		t.Errorf("stopping: %s", state(id))
	}
	id = f.deliver(t, day(), nil)
	if _, err := f.st.db.Exec(`DELETE FROM jobs`); err != nil {
		t.Fatal(err)
	}
	now = now.Add(retryWait + time.Minute)
	w.runner().TickOnce(t.Context())
	if state(id) != colComplete {
		t.Errorf("without a job: %s", state(id))
	}
	id = f.deliver(t, day(), nil)
	if _, err := f.st.db.Exec(`DELETE FROM parts`); err != nil {
		t.Fatal(err)
	}
	w.runner().TickOnce(t.Context())
	if state(id) != colFailed+"parts" {
		t.Errorf("without its parts: %s", state(id))
	}
}
