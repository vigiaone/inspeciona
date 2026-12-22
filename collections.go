package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// A collection arrives in steps (begin, parts, finish: api.go) and is processed by the worker, in
// one transaction. The rules (docs/decisions/0006):
//
//   - A finding is new the first time its key is stored. It is baseline (not news) when its kind
//     had never been read in full on that cluster.
//   - A finding goes away only when its kind was read in full: at once when its image or resource
//     was reported without it; when the image or resource was not reported at all, only after
//     carry, because the operator deletes a report before it makes the next one. An image with
//     several tags in use counts as reported only when every tag was, or was replaced.
//   - A kind that was not read in full changes nothing that is stored.

// Collection states.
const (
	colReceiving   = "receiving"   // begun, not finished
	colQueued      = "queued"      // finished, waiting for the worker
	colComplete    = "complete"    // every kind was read in full
	colPartial     = "partial"     // some kind was not
	colFailed      = "failed"      // the worker could not store it
	colInterrupted = "interrupted" // never finished
)

// carry is how long a finding stands with nothing said about its image or resource. The nodes'
// benchmark runs once a week and its pods can be lost to a drain.
var carry = map[string]time.Duration{wire.Node: 15 * 24 * time.Hour}

const defaultCarry = 7 * 24 * time.Hour

func carryOf(kind string) time.Duration {
	if d, ok := carry[kind]; ok {
		return d
	}
	return defaultCarry
}

// What one collection may cost the worker, which puts it together in memory: a real day of a
// cluster with 150 images is about 1.5 MB.
const (
	maxCollection = 8 << 20            // bytes of its parts, all together
	maxQueued     = 3                  // finished and not processed yet, by cluster
	staleQueued   = 48 * time.Hour     // queued for this long, its job is lost: given up
	keepFailed    = 7 * 24 * time.Hour // the parts of a failed one, to look into it
)

// staleReceiving is when a collection that never finished is given up.
const staleReceiving = 2 * time.Hour

// collection is one row of collections.
type collection struct {
	ID        int64
	Cluster   string
	State     string
	Started   time.Time // when the collector began to read
	Received  time.Time
	Finished  time.Time
	By        string
	Collector string
	Seed      bool // the cluster's first
	Parts     int
	Sources   map[string]wire.Source
	New       int
	Gone      int
	Open      int
	Critical  int
	High      int
	Images    int
	Listing   string                    // which vulnerabilities the collector lists
	Counts    map[string]map[string]int // open findings by kind and severity
	Unscanned []string                  // workloads running with no vulnerability report: often an image too large to scan
	Error     string                    // a code, col_err_<code> on the page
}

// Missing are the kinds that were not read in full.
func (c collection) Missing() []string {
	out := []string{}
	for _, k := range wire.Kinds {
		if !c.Sources[k].OK {
			out = append(out, k)
		}
	}
	return out
}

// Done says whether its findings are stored.
func (c collection) Done() bool { return c.State == colComplete || c.State == colPartial }

var (
	errState  = errors.New("the collection is not open")
	errBusy   = errors.New("too many collections wait for the worker")
	errTooBig = errors.New("the collection is too big")
	errParts  = errors.New("parts are missing")
)

// beginCollection opens one; another still open for the same cluster is given up.
func (s *store) beginCollection(ctx context.Context, b wire.Begin, by string, now time.Time) (collection, error) {
	c := collection{Cluster: b.Cluster, State: colReceiving, Started: b.StartedAt.UTC().Truncate(time.Second), Received: now.UTC().Truncate(time.Second), By: by, Collector: b.Collector,
		Listing: fmt.Sprintf("%s %g", strings.Join(b.Listed, ","), b.UnknownScore)}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return c, err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	var queued int
	if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM collections WHERE cluster = ? AND state = 'queued'`), b.Cluster).Scan(&queued); err != nil {
		return c, err
	}
	if queued >= maxQueued {
		return c, errBusy
	}
	if err := s.interrupt(ctx, tx, `cluster = ?`, b.Cluster); err != nil {
		return c, err
	}
	if err := tx.QueryRowContext(ctx, s.q(`INSERT INTO collections (cluster, state, started_at, received_at, created_by, collector, listing)
  VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`), c.Cluster, c.State, dbTime(c.Started), dbTime(c.Received), by, c.Collector, c.Listing).Scan(&c.ID); err != nil {
		return c, err
	}
	return c, tx.Commit()
}

// interrupt gives up the open collections that match, with their parts.
func (s *store) interrupt(ctx context.Context, tx *sql.Tx, cond string, arg any) error {
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM parts WHERE collection_id IN (SELECT id FROM collections WHERE state = 'receiving' AND `+cond+`)`), arg); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, s.q(`UPDATE collections SET state = 'interrupted' WHERE state = 'receiving' AND `+cond), arg)
	return err
}

// addPart keeps a part of an open collection; the same part sent again replaces itself.
func (s *store) addPart(ctx context.Context, id int64, part int, body []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	if err := s.lockOpen(ctx, tx, id); err != nil {
		return err
	}
	var sum int
	if err := tx.QueryRowContext(ctx, s.q(`SELECT COALESCE(SUM(size), 0) FROM parts WHERE collection_id = ? AND part <> ?`), id, part).Scan(&sum); err != nil {
		return err
	}
	if sum+len(body) > maxCollection {
		return errTooBig
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO parts (collection_id, part, size, body) VALUES (?, ?, ?, ?)
  ON CONFLICT (collection_id, part) DO UPDATE SET size = excluded.size, body = excluded.body`), id, part, len(body), string(body)); err != nil {
		return err
	}
	return tx.Commit()
}

// lockOpen holds an open collection's row until the transaction ends (errState when it is not
// open), so parts sent at the same time, and the finish, are counted one after the other.
func (s *store) lockOpen(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := tx.ExecContext(ctx, s.q(`UPDATE collections SET state = state WHERE id = ? AND state = 'receiving'`), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errState
	}
	return nil
}

// closeOpen checks that every part is there and marks the collection queued.
func (s *store) closeOpen(ctx context.Context, id int64, f wire.Finish) error {
	src, err := json.Marshal(f.Sources)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	if err := s.lockOpen(ctx, tx, id); err != nil {
		return err
	}
	var n, top int
	if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*), COALESCE(MAX(part), 0) FROM parts WHERE collection_id = ?`), id).Scan(&n, &top); err != nil {
		return err
	}
	if n != f.Parts || top != f.Parts {
		return errParts
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE collections SET state = 'queued', parts = ?, sources = ? WHERE id = ?`), f.Parts, string(src), id); err != nil {
		return err
	}
	return tx.Commit()
}

// finishCollection closes it and queues it for the worker. Asked again, it queues again if
// needed and changes nothing else.
func (s *store) finishCollection(ctx context.Context, id int64, f wire.Finish, now time.Time) error {
	c, err := s.collection(ctx, id)
	if err != nil {
		return err
	}
	switch c.State {
	case colReceiving:
		if err := s.closeOpen(ctx, id, f); err != nil {
			return err
		}
	case colQueued:
	case colInterrupted:
		return errState
	default:
		return nil // processed already: the first finish's answer was lost
	}
	err = s.jobs.EnqueueWith(jobProcess, fmt.Sprintf("%s@%d", jobProcess, id), fmt.Sprint(id), c.By, now, now)
	if errors.Is(err, jobs.ErrQueued) {
		return nil
	}
	return err
}

const collectionCols = `id, cluster, state, started_at, received_at, finished_at, created_by, collector, seed, parts, sources,
  new_findings, gone, open_findings, critical, high, images, listing, counts, unscanned, error`

func scanCollection(sc interface{ Scan(...any) error }) (collection, error) {
	var (
		c                   collection
		started, recv, done sql.NullString
		seed                int
		src, counts, bare   string
	)
	err := sc.Scan(&c.ID, &c.Cluster, &c.State, &started, &recv, &done, &c.By, &c.Collector, &seed, &c.Parts, &src,
		&c.New, &c.Gone, &c.Open, &c.Critical, &c.High, &c.Images, &c.Listing, &counts, &bare, &c.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return c, errNotFound
	}
	if err != nil {
		return c, err
	}
	c.Started, c.Received, c.Finished, c.Seed = dbkit.ParseTime(started), dbkit.ParseTime(recv), dbkit.ParseTime(done), seed == 1
	c.Unscanned = lines(bare)
	if err := json.Unmarshal([]byte(counts), &c.Counts); err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(src), &c.Sources)
}

func (s *store) collection(ctx context.Context, id int64) (collection, error) {
	return scanCollection(s.db.QueryRowContext(ctx, s.q(`SELECT `+collectionCols+` FROM collections WHERE id = ?`), id))
}

func (s *store) queryCollections(ctx context.Context, query string, args ...any) ([]collection, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []collection{}
	for rows.Next() {
		c, err := scanCollection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// collections is one page, newest first ("" cluster: all), and how many there are.
func (s *store) collections(ctx context.Context, cluster string, limit, offset int) ([]collection, int, error) {
	where, args := "", []any{}
	if cluster != "" {
		where, args = ` WHERE cluster = ?`, append(args, cluster)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM collections`+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	out, err := s.queryCollections(ctx, `SELECT `+collectionCols+` FROM collections`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	return out, total, err
}

// lastCollections is the newest stored collection of each cluster, by name.
func (s *store) lastCollections(ctx context.Context) (map[string]collection, error) {
	cs, err := s.queryCollections(ctx, `SELECT `+collectionCols+` FROM collections WHERE id IN
  (SELECT MAX(id) FROM collections WHERE state IN ('complete', 'partial') GROUP BY cluster)`)
	out := map[string]collection{}
	for _, c := range cs {
		out[c.Cluster] = c
	}
	return out, err
}

// seenRow is one finding of the collection being processed.
type seenRow struct {
	finding
	os bool
}

// view is a collection's items put together.
type view struct {
	images     map[string]*wire.Image     // repo \0 tag
	resources  map[string]map[string]bool // by kind: what was reported, with findings or not
	benchmarks []*wire.Benchmark
	findings   map[string]seenRow // by key
	carried    map[string]bool    // images with a tag that is stored, not reported and not replaced
	secrets    []*wire.Secrets
	configs    []*wire.Resource
}

func (v *view) reported(kind, resource string) {
	if v.resources[kind] == nil {
		v.resources[kind] = map[string]bool{}
	}
	v.resources[kind][resource] = true
}

func (v *view) add(f finding, osPkg bool) {
	if old, ok := v.findings[f.Key]; ok && severityRank(old.Severity) <= severityRank(f.Severity) {
		return
	}
	v.findings[f.Key] = seenRow{f, osPkg}
}

// read puts the parts of a collection together. ok are the kinds read in full: the others'
// items are left out.
func (s *store) readParts(ctx context.Context, tx *sql.Tx, id int64, ok map[string]bool) (*view, error) {
	v := &view{images: map[string]*wire.Image{}, resources: map[string]map[string]bool{}, findings: map[string]seenRow{}, carried: map[string]bool{}}
	rows, err := tx.QueryContext(ctx, s.q(`SELECT body FROM parts WHERE collection_id = ? ORDER BY part`), id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := map[string]map[wire.Workload]bool{} // by image: a set, for an image spread over many parts
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var p wire.Part
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		for _, it := range p.Items {
			switch {
			case it.Image != nil && ok[wire.Vuln]:
				k := it.Image.Repo + "\x00" + it.Image.Tag
				m, add := v.images[k], it.Image.Workloads
				if m == nil {
					m = it.Image
					m.Workloads, v.images[k], used[k] = nil, m, map[wire.Workload]bool{}
				} else {
					m.Vulns = append(m.Vulns, it.Image.Vulns...)
				}
				for _, w := range add {
					if !used[k][w] {
						used[k][w] = true
						m.Workloads = append(m.Workloads, w)
					}
				}
			case it.Secrets != nil && ok[wire.Secret]:
				v.secrets = append(v.secrets, it.Secrets)
			case it.Resource != nil && ok[it.Resource.Kind]:
				v.configs = append(v.configs, it.Resource)
			case it.Benchmark != nil && ok[benchmarkKind(it.Benchmark)]:
				v.benchmarks = append(v.benchmarks, it.Benchmark)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	v.derive()
	return v, nil
}

func benchmarkKind(b *wire.Benchmark) string {
	if b.Node != "" {
		return wire.Node
	}
	return wire.Compliance
}

// derive makes the findings out of the items.
func (v *view) derive() {
	// a finished Job keeps an old image around: it counts only when nothing else runs that image
	live := map[string]bool{}
	for _, m := range v.images {
		if running(m) {
			live[m.Repo] = true
		}
	}
	for _, k := range slices.Sorted(maps.Keys(v.images)) {
		m := v.images[k]
		v.reported(wire.Vuln, m.Repo)
		if live[m.Repo] && !running(m) {
			delete(v.images, k)
			continue
		}
		for _, x := range m.Vulns {
			// the tag and the versions stay out of the key: an update that does not fix it is the same finding
			v.add(finding{Kind: wire.Vuln, Key: wire.Key(wire.Vuln, m.Repo, x.ID, x.Package), Severity: x.Severity, Resource: m.Repo,
				Ident: x.ID, Package: x.Package, Version: x.Version, Fixed: x.Fixed, Title: wire.Clean(x.Title)}, x.OS)
		}
	}
	for _, x := range v.secrets {
		v.reported(wire.Secret, x.Repo)
		for _, r := range x.Rows {
			v.add(finding{Kind: wire.Secret, Key: wire.Key(wire.Secret, x.Repo, r.Rule, r.Target), Severity: r.Severity, Resource: x.Repo,
				Ident: r.Rule, Package: wire.Clean(r.Target), Title: wire.Clean(r.Title)}, false)
		}
	}
	for _, x := range v.configs {
		v.reported(x.Kind, x.Path())
		for _, c := range x.Checks {
			v.add(finding{Kind: x.Kind, Key: wire.Key(x.Kind, x.Path(), c.ID), Severity: c.Severity, Resource: x.Path(), Ident: c.ID, Title: wire.Clean(c.Title)}, false)
		}
	}
	for _, b := range v.benchmarks {
		kind, resource := benchmarkKind(b), b.Name
		if b.Node != "" {
			resource = b.Node
		}
		v.reported(kind, resource)
		for _, c := range b.Controls {
			v.add(finding{Kind: kind, Key: wire.Key(kind, resource, b.Name, c.ID), Severity: c.Severity, Resource: resource, Ident: c.ID, Title: wire.Clean(c.Title)}, false)
		}
	}
}

// running says whether something other than a finished Job uses the image.
func running(m *wire.Image) bool {
	return len(m.Workloads) == 0 || slices.ContainsFunc(m.Workloads, func(w wire.Workload) bool { return !w.Job })
}

// paths are where an image runs, each once.
func paths(m *wire.Image) []string {
	out, seen := []string{}, map[string]bool{}
	for _, w := range m.Workloads {
		if p := (wire.Resource{Namespace: w.Namespace, Type: w.Kind, Name: w.Name}).Path(); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// lines splits a stored list; the empty text is the empty list.
func lines(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "\n")
}

// unscanned are the workloads whose configuration was reported and whose images were not.
func (v *view) unscanned() []string {
	seen := map[string]bool{}
	for _, m := range v.images {
		for _, p := range paths(m) {
			seen[p] = true
		}
	}
	out := []string{}
	for _, r := range v.configs {
		if r.Kind == wire.Config && slices.Contains([]string{"Deployment", "StatefulSet", "DaemonSet"}, r.Type) && !seen[r.Path()] {
			out = append(out, r.Path())
		}
	}
	slices.Sort(out)
	return out
}

type knownFinding struct {
	id       int64
	kind     string
	resource string
	same     string // what a new sighting may change
	lastSeen time.Time
	gone     bool
}

func sameOf(f finding, osPkg bool) string {
	return strings.Join([]string{f.Severity, f.Version, f.Fixed, f.Title, fmt.Sprint(osPkg)}, "\x00")
}

// processCollection stores a queued collection. One already processed is returned as it is.
func (s *store) processCollection(ctx context.Context, id int64, now time.Time) (collection, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return collection{}, err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	q := s.q
	c, err := scanCollection(tx.QueryRowContext(ctx, q(`SELECT `+collectionCols+` FROM collections WHERE id = ?`), id))
	if err != nil || c.State != colQueued {
		return c, err
	}
	at := dbTime(now)
	c.Finished = now

	first := map[string]bool{} // kinds read in full before
	if err := each(ctx, tx, q(`SELECT kind FROM sources WHERE cluster = ?`), []any{c.Cluster}, func(rows *sql.Rows) error {
		var k string
		err := rows.Scan(&k)
		first[k] = true
		return err
	}); err != nil {
		return c, err
	}
	c.Seed = len(first) == 0
	var listing string
	if err := tx.QueryRowContext(ctx, q(`SELECT listing FROM collections WHERE cluster = ? AND state IN ('complete', 'partial') ORDER BY id DESC LIMIT 1`), c.Cluster).Scan(&listing); err == nil && listing != c.Listing {
		delete(first, wire.Vuln) // the list changed, not the cluster
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	ok := map[string]bool{}
	c.State = colComplete
	for _, k := range wire.Kinds {
		if ok[k] = c.Sources[k].OK && c.Sources[k].Reports > 0; !ok[k] {
			c.State = colPartial
		}
	}
	v, err := s.readParts(ctx, tx, id, ok)
	if err != nil {
		return c, err
	}

	if err := s.saveImages(ctx, tx, c.Cluster, v, ok[wire.Vuln], now); err != nil {
		return c, err
	}

	known := map[string]knownFinding{}
	if err := each(ctx, tx, q(`SELECT key, id, kind, resource, severity, version, fixed, title, os_package, last_seen, gone_at IS NOT NULL FROM findings WHERE cluster = ?`),
		[]any{c.Cluster}, func(rows *sql.Rows) error {
			var (
				key   string
				k     knownFinding
				f     finding
				osPkg int
				last  sql.NullString
			)
			if err := rows.Scan(&key, &k.id, &k.kind, &k.resource, &f.Severity, &f.Version, &f.Fixed, &f.Title, &osPkg, &last, &k.gone); err != nil {
				return err
			}
			k.same, k.lastSeen = sameOf(f, osPkg == 1), dbkit.ParseTime(last)
			known[key] = k
			return nil
		}); err != nil {
		return c, err
	}

	var still []any // ids seen again with nothing changed
	var fresh [][]any
	for _, key := range slices.Sorted(maps.Keys(v.findings)) {
		f := v.findings[key]
		k, old := known[key]
		switch {
		case !old:
			baseline := !first[f.Kind]
			if !baseline {
				c.New++
			}
			fresh = append(fresh, []any{c.Cluster, key, f.Kind, f.Severity, f.Resource, f.Ident, f.Package, f.Version, f.Fixed, bit(f.os), f.Title, at, at, id, bit(baseline)})
		case k.gone:
			// back after it was gone: a new occurrence, so an old "it is fine" no longer covers it
			c.New++
			if _, err := tx.ExecContext(ctx, q(`UPDATE findings SET last_seen = ?, gone_at = NULL, gone_in = 0, opened_in = ?, baseline = 0, ignored_at = NULL, ignored_by = '',
  severity = ?, version = ?, fixed = ?, title = ?, os_package = ? WHERE id = ?`), at, id, f.Severity, f.Version, f.Fixed, f.Title, bit(f.os), k.id); err != nil {
				return c, err
			}
		case k.same != sameOf(f.finding, f.os):
			if _, err := tx.ExecContext(ctx, q(`UPDATE findings SET last_seen = ?, severity = ?, version = ?, fixed = ?, title = ?, os_package = ? WHERE id = ?`),
				at, f.Severity, f.Version, f.Fixed, f.Title, bit(f.os), k.id); err != nil {
				return c, err
			}
		default:
			still = append(still, k.id)
		}
	}
	const row = `(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	for chunk := range slices.Chunk(fresh, 200) {
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO findings (cluster, key, kind, severity, resource, ident, package, version, fixed, os_package, title,
  first_seen, last_seen, opened_in, baseline) VALUES `+strings.TrimSuffix(strings.Repeat(row+", ", len(chunk)), ", ")), slices.Concat(chunk...)...); err != nil {
			return c, err
		}
	}
	if err := s.setMany(ctx, tx, `UPDATE findings SET last_seen = ?`, []any{at}, still); err != nil {
		return c, err
	}
	var gone []any
	for key, k := range known {
		if _, seen := v.findings[key]; seen || k.gone || !ok[k.kind] {
			continue
		}
		silent := !v.resources[k.kind][k.resource]
		if k.kind == wire.Vuln || k.kind == wire.Secret {
			silent = silent || v.carried[k.resource]
		}
		if silent && now.Sub(k.lastSeen) <= carryOf(k.kind) {
			continue
		}
		gone = append(gone, k.id)
	}
	c.Gone = len(gone)
	if err := s.setMany(ctx, tx, `UPDATE findings SET gone_at = ?, gone_in = ?`, []any{at, id}, gone); err != nil {
		return c, err
	}

	for _, b := range v.benchmarks {
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO benchmarks (cluster, name, node, pass, fail, warn, run_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (cluster, name, node) DO UPDATE SET pass = excluded.pass, fail = excluded.fail, warn = excluded.warn, run_at = excluded.run_at, last_seen = excluded.last_seen`),
			c.Cluster, b.Name, b.Node, b.Pass, b.Fail, b.Warn, nullTime(b.RunAt), at); err != nil {
			return c, err
		}
	}
	for k := range ok {
		if !ok[k] {
			continue
		}
		if _, err := tx.ExecContext(ctx, q(`INSERT INTO sources (cluster, kind, first_ok, last_ok) VALUES (?, ?, ?, ?)
  ON CONFLICT (cluster, kind) DO UPDATE SET last_ok = excluded.last_ok`), c.Cluster, k, at, at); err != nil {
			return c, err
		}
	}

	counts, err := s.countsOn(ctx, tx)
	if err != nil {
		return c, err
	}
	if n := counts[c.Cluster]; n != nil {
		c.Open, c.Critical, c.High, c.Counts = n.Open, n.BySeverity["critical"], n.BySeverity["high"], n.ByKind
	}
	if err := tx.QueryRowContext(ctx, q(`SELECT COUNT(*) FROM images WHERE cluster = ? AND gone_at IS NULL`), c.Cluster).Scan(&c.Images); err != nil {
		return c, err
	}
	if ok[wire.Vuln] && ok[wire.Config] {
		c.Unscanned = v.unscanned()
	}
	byKind, err := json.Marshal(c.Counts)
	if err != nil {
		return c, err
	}
	if _, err := tx.ExecContext(ctx, q(`UPDATE collections SET state = ?, finished_at = ?, seed = ?, new_findings = ?, gone = ?, open_findings = ?, critical = ?, high = ?, images = ?, counts = ?, unscanned = ? WHERE id = ?`),
		c.State, at, bit(c.Seed), c.New, c.Gone, c.Open, c.Critical, c.High, c.Images, string(byKind), strings.Join(c.Unscanned, "\n"), id); err != nil {
		return c, err
	}
	if _, err := tx.ExecContext(ctx, q(`DELETE FROM parts WHERE collection_id = ?`), id); err != nil {
		return c, err
	}
	return c, tx.Commit()
}

// each reads a whole result before the transaction writes: SQLite has one connection, so a
// write while rows are open would wait forever.
func each(ctx context.Context, tx *sql.Tx, query string, args []any, fn func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// setMany runs an UPDATE over many ids, some at a time.
func (s *store) setMany(ctx context.Context, tx *sql.Tx, update string, args, ids []any) error {
	for chunk := range slices.Chunk(ids, 500) {
		in := strings.TrimSuffix(strings.Repeat("?, ", len(chunk)), ", ")
		if _, err := tx.ExecContext(ctx, s.q(update+` WHERE id IN (`+in+`)`), slices.Concat(args, chunk)...); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) saveImages(ctx context.Context, tx *sql.Tx, cluster string, v *view, ok bool, now time.Time) error {
	if !ok {
		return nil
	}
	at := dbTime(now)
	usedBy := map[string]map[string]bool{} // workload -> the images it uses now
	for _, m := range v.images {
		var osCrit, osHigh int
		for _, x := range m.Vulns {
			if x.OS && x.Fixed != "" {
				switch x.Severity {
				case "critical":
					osCrit++
				case "high":
					osHigh++
				}
			}
		}
		where := paths(m)
		for _, p := range where {
			now := usedBy[p]
			if now == nil {
				now = map[string]bool{}
				usedBy[p] = now
			}
			now[m.Repo] = true
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO images (cluster, repo, tag, digest, os, workloads, critical, high, medium, low, unknown, os_critical, os_high, first_seen, last_seen)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (cluster, repo, tag) DO UPDATE SET digest = excluded.digest, os = excluded.os, workloads = excluded.workloads, critical = excluded.critical, high = excluded.high,
  medium = excluded.medium, low = excluded.low, unknown = excluded.unknown, os_critical = excluded.os_critical, os_high = excluded.os_high, last_seen = excluded.last_seen, gone_at = NULL`),
			cluster, m.Repo, m.Tag, m.Digest, m.OS, strings.Join(where, "\n"), m.Counts.Critical, m.Counts.High, m.Counts.Medium, m.Counts.Low, m.Counts.Unknown, osCrit, osHigh, at, at); err != nil {
			return err
		}
	}
	// A tag not reported now is gone at once when a workload that used it uses another tag of the
	// same image (it was updated); otherwise only after carry, and until then the image's findings
	// stay too (v.carried).
	type id struct{ repo, tag string }
	var out []id
	if err := each(ctx, tx, s.q(`SELECT repo, tag, workloads, last_seen FROM images WHERE cluster = ? AND gone_at IS NULL`), []any{cluster}, func(rows *sql.Rows) error {
		var (
			x     id
			where string
			last  sql.NullString
		)
		if err := rows.Scan(&x.repo, &x.tag, &where, &last); err != nil {
			return err
		}
		if v.images[x.repo+"\x00"+x.tag] != nil {
			return nil
		}
		if slices.ContainsFunc(lines(where), func(p string) bool { return usedBy[p][x.repo] }) || now.Sub(dbkit.ParseTime(last)) > defaultCarry {
			out = append(out, x)
		} else {
			v.carried[x.repo] = true
		}
		return nil
	}); err != nil {
		return err
	}
	for _, x := range out {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE images SET gone_at = ? WHERE cluster = ? AND repo = ? AND tag = ?`), at, cluster, x.repo, x.tag); err != nil {
			return err
		}
	}
	return nil
}

// failCollection marks one the worker could not store.
func (s *store) failCollection(ctx context.Context, id int64, code string) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE collections SET state = 'failed', error = ? WHERE id = ? AND state = 'queued'`), code, id)
	return err
}

// upkeep gives up the collections that never finished and deletes what has been over for longer
// than keep: collections, gone findings and gone images. The last collections of a cluster that
// stopped sending stay (they are what its page shows).
func (s *store) upkeep(ctx context.Context, keep time.Duration, now time.Time) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() // #nosec G104 -- after Commit it is a no-op
	if err := s.interrupt(ctx, tx, `received_at < ?`, dbTime(now.Add(-staleReceiving))); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE collections SET state = 'failed', error = 'lost' WHERE state = 'queued' AND received_at < ?`), dbTime(now.Add(-staleQueued))); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM parts WHERE collection_id IN (SELECT id FROM collections WHERE state = 'failed' AND received_at < ?)`), dbTime(now.Add(-keepFailed))); err != nil {
		return 0, err
	}
	old, removed := dbTime(now.Add(-keep)), 0
	for _, del := range []string{
		`DELETE FROM findings WHERE gone_at < ?`,
		`DELETE FROM images WHERE gone_at < ?`,
		`DELETE FROM benchmarks WHERE last_seen < ?`,
		`DELETE FROM collections WHERE received_at < ? AND state <> 'queued' AND id NOT IN
  (SELECT MAX(id) FROM collections WHERE state IN ('complete', 'partial') GROUP BY cluster)`,
	} {
		res, err := tx.ExecContext(ctx, s.q(del), old)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		removed += int(n)
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO upkeep (at, removed) VALUES (?, ?)`), dbTime(now), removed); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM upkeep WHERE at < ?`), old); err != nil {
		return 0, err
	}
	return removed, tx.Commit()
}

// lastUpkeep is when upkeep last ran (the worker's LastRun): zero when it never did.
func (s *store) lastUpkeep(ctx context.Context) (time.Time, error) {
	var at sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT MAX(at) FROM upkeep`).Scan(&at)
	return dbkit.ParseTime(at), err
}

// describe is a collection in one line, for the job's result.
func (c collection) describe() string {
	head := c.Cluster
	if c.Seed {
		head += " (first collection)"
	}
	out := fmt.Sprintf("%s: %s, %d open, %d new, %d gone", head, c.State, c.Open, c.New, c.Gone)
	if m := c.Missing(); len(m) > 0 {
		out += "; not read: " + strings.Join(m, ", ")
	}
	return out
}
