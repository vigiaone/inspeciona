package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// The panel: the summary, the findings (an editor ignores one, or makes it an exception), the
// images, what to rebuild, the benchmarks, the collections and the exceptions. Every page needs a
// viewer; every form an editor and the CSRF check (server.go).

// audit logs one change made by a person or a token (stdout, one line, quoted values): the
// database keeps only the current state (a reopened finding forgets who ignored it, a deleted
// exception leaves nothing), so the log is the trail of who did what.
func audit(by, action string, kv ...any) {
	line := "audit: by=%q action=%s"
	args := []any{by, action}
	for i := 0; i+1 < len(kv); i += 2 {
		line += " %s=%q"
		args = append(args, kv[i], fmt.Sprint(kv[i+1]))
	}
	log.Printf(line, args...)
}

const (
	pageRows   = 100 // rows on one page; the rest behind "next"
	topChanges = 8   // resources in each "since the last collection" list
	maxQuery   = 200 // bytes of a search
)

// change is what a collection opened or retired on one resource.
type change struct {
	Kind     string
	Resource string
	Findings int
	Critical int
	Fixable  int
}

// changes are the critical and high findings a collection opened ("opened_in") or retired
// ("gone_in"), by resource, the most critical first.
func (s *store) changes(ctx context.Context, column string, id int64, limit int) ([]change, error) {
	cond := `gone_in = ?`
	if column == "opened_in" {
		cond = `opened_in = ? AND baseline = 0`
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT kind, resource, COUNT(*), SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), SUM(CASE WHEN fixed <> '' THEN 1 ELSE 0 END)
  FROM findings WHERE severity IN ('critical', 'high') AND `+cond+` GROUP BY kind, resource ORDER BY 4 DESC, 3 DESC, resource LIMIT ?`), id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []change{}
	for rows.Next() {
		var c change
		if err := rows.Scan(&c.Kind, &c.Resource, &c.Findings, &c.Critical, &c.Fixable); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// clusterView is a cluster of the file with what the database knows of it.
type clusterView struct {
	clusterConfig
	Last     collection
	Late     bool // nothing for stale_hours
	Count    clusterCount
	Groups   groupCount // what there is to solve
	Rebuild  int
	Appeared []change
	Resolved []change
	History  []collection // the last ones stored, newest first
}

// Kinds are the kinds with something open, in the pages' order.
func (v clusterView) Kinds() []string {
	out := []string{}
	for _, k := range wire.Kinds {
		if len(v.Count.ByKind[k]) > 0 {
			out = append(out, k)
		}
	}
	return out
}

// clusterViews is every cluster of the file, and the names with data that are no longer in it.
func (s *server) clusterViews(ctx context.Context) ([]clusterView, []string, error) {
	last, err := s.st.lastCollections(ctx)
	if err != nil {
		return nil, nil, err
	}
	cs, err := s.st.counts(ctx)
	if err != nil {
		return nil, nil, err
	}
	set := s.settings()
	solve, _, err := s.st.groups(ctx, "", "", set.own)
	if err != nil {
		return nil, nil, err
	}
	groups := countGroups(solve)
	views, others := []clusterView{}, []string{}
	for _, cc := range set.clusters {
		v := clusterView{clusterConfig: cc, Last: last[cc.Name], Groups: groups[cc.Name], Count: clusterCount{BySeverity: map[string]int{}, ByKind: map[string]map[string]int{}}}
		if c := cs[cc.Name]; c != nil {
			v.Count = *c
		}
		v.Late = s.now().Sub(v.Last.Finished) > set.stale
		if v.Last.ID != 0 {
			if v.Appeared, err = s.st.changes(ctx, "opened_in", v.Last.ID, topChanges); err != nil {
				return nil, nil, err
			}
			if v.Resolved, err = s.st.changes(ctx, "gone_in", v.Last.ID, topChanges); err != nil {
				return nil, nil, err
			}
		}
		if _, v.Rebuild, err = s.st.images(ctx, imagesRebuild, cc.Name, set.own, 1, 0); err != nil {
			return nil, nil, err
		}
		if v.History, err = s.st.queryCollections(ctx, `SELECT `+collectionCols+` FROM collections WHERE cluster = ? AND state IN ('complete', 'partial') ORDER BY id DESC LIMIT 7`, cc.Name); err != nil {
			return nil, nil, err
		}
		views = append(views, v)
	}
	for name := range last {
		if !hasCluster(set.clusters, name) {
			others = append(others, name)
		}
	}
	slices.Sort(others)
	return views, others, nil
}

type summaryData struct {
	Clusters []clusterView
	Others   []string // clusters with data that are no longer in the file
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	if p.Account == "" {
		s.render(w, http.StatusOK, "index.html", p)
		return
	}
	if u, ok := s.auth.User(r); !ok || u.Level < auth.Viewer { // "/" is open to all, so it asks here
		s.renderError(w, r, http.StatusForbidden)
		return
	}
	p.Nav = "summary"
	vs, others, err := s.clusterViews(r.Context())
	if err != nil {
		s.fail(w, r, "summary", err)
		return
	}
	p.Data = summaryData{vs, others}
	s.render(w, http.StatusOK, "summary.html", p)
}

// clusterParam is the ?cluster= of a page: "" (every cluster) or one in the file.
func (s *server) clusterParam(r *http.Request) string {
	if c := r.URL.Query().Get("cluster"); hasCluster(s.settings().clusters, c) {
		return c
	}
	return ""
}

// number is a positive number from a query, or 0.
func number(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		return 0
	}
	return n
}

// pageParam is the ?page= of a list, from 1.
func pageParam(r *http.Request) int {
	return int(min(max(number(r.URL.Query().Get("page")), 1), 10000))
}

// pager is the previous and next page of a list ("" when there is none).
type pager struct{ Prev, Next string }

func pages(page, total int, link func(int) string) pager {
	var p pager
	if page > 1 {
		p.Prev = link(page - 1)
	}
	if page*pageRows < total {
		p.Next = link(page + 1)
	}
	return p
}

type findingsData struct {
	Filter     findingFilter
	States     []string
	Kinds      []string
	Severities []string
	Clusters   []clusterConfig
	Findings   []finding
	Total      int
	Pager      pager
	Done       string // a text key: what the last action did
	Back       string // this list's query, for the forms to come back to
}

func (s *server) handleFindings(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "findings"
	q := r.URL.Query()
	ff := findingFilter{Cluster: s.clusterParam(r), State: q.Get("state"), Query: q.Get("q"), New: q.Get("new") == "1", Fixable: q.Get("fixable") == "1",
		OpenedIn: number(q.Get("opened_in")), GoneIn: number(q.Get("gone_in"))}
	if !slices.Contains(findingStates, ff.State) {
		ff.State = stateOpen
	}
	if k := q.Get("kind"); slices.Contains(wire.Kinds, k) {
		ff.Kind = k
	}
	if v := q.Get("severity"); slices.Contains(wire.Severities, v) {
		ff.Severity = v
	}
	if len(ff.Query) > maxQuery {
		ff.Query = ""
	}
	if v := q.Get("resource"); len(v) <= wire.MaxName {
		ff.Resource = v
	}
	if v := q.Get("ident"); len(v) <= wire.MaxName {
		ff.Ident = v
	}
	page := pageParam(r)
	fs, total, err := s.st.findings(r.Context(), ff, pageRows, (page-1)*pageRows)
	if err != nil {
		s.fail(w, r, "findings", err)
		return
	}
	link := func(n int) string {
		v := url.Values{"state": {ff.State}, "page": {strconv.Itoa(n)}}
		for k, x := range map[string]string{"cluster": ff.Cluster, "kind": ff.Kind, "severity": ff.Severity, "q": ff.Query, "resource": ff.Resource, "ident": ff.Ident} {
			if x != "" {
				v.Set(k, x)
			}
		}
		for k, on := range map[string]bool{"new": ff.New, "fixable": ff.Fixable} {
			if on {
				v.Set(k, "1")
			}
		}
		for k, id := range map[string]int64{"opened_in": ff.OpenedIn, "gone_in": ff.GoneIn} {
			if id > 0 {
				v.Set(k, strconv.FormatInt(id, 10))
			}
		}
		return v.Encode()
	}
	d := findingsData{Filter: ff, States: findingStates, Kinds: wire.Kinds, Severities: wire.Severities, Clusters: s.settings().clusters,
		Findings: fs, Total: total, Pager: pages(page, total, link), Back: link(page)}
	switch q.Get("done") {
	case "ignored", "reopened", "excepted":
		d.Done = "done_" + q.Get("done")
	}
	p.Data = d
	s.render(w, http.StatusOK, "findings.html", p)
}

// rowID is the {id} of a form; 0 when it is not a number.
func rowID(r *http.Request) int64 { return number(r.PathValue("id")) }

// back is where a finding form returns: the list it came from (only its own query).
func back(r *http.Request, done string) string {
	v, _ := url.ParseQuery(r.PostFormValue("back"))
	keep := url.Values{}
	for _, k := range []string{"cluster", "state", "kind", "severity", "q", "resource", "ident", "new", "fixable", "opened_in", "gone_in", "page"} {
		if x := v.Get(k); x != "" {
			keep.Set(k, x)
		}
	}
	keep.Set("done", done)
	return "/findings?" + keep.Encode()
}

func (s *server) handleIgnore(w http.ResponseWriter, r *http.Request) { s.setIgnored(w, r, true) }

func (s *server) handleReopen(w http.ResponseWriter, r *http.Request) { s.setIgnored(w, r, false) }

func (s *server) setIgnored(w http.ResponseWriter, r *http.Request, on bool) {
	id := rowID(r)
	u, _ := s.auth.User(r)
	err := s.st.setIgnored(r.Context(), id, on, u.Key(), s.now())
	switch {
	case errors.Is(err, errNotFound):
		s.renderError(w, r, http.StatusNotFound)
		return
	case err != nil:
		s.fail(w, r, "ignore", err)
		return
	}
	audit(u.Key(), ignoreAction(on), "finding", id)
	done := "reopened"
	if on {
		done = "ignored"
	}
	http.Redirect(w, r, back(r, done), http.StatusSeeOther)
}

// handleExceptFinding makes one finding an exception (its key): it stays expected even when it
// goes away and is found again.
func (s *server) handleExceptFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.st.finding(r.Context(), rowID(r))
	if errors.Is(err, errNotFound) {
		s.renderError(w, r, http.StatusNotFound)
		return
	} else if err != nil {
		s.fail(w, r, "finding", err)
		return
	}
	u, _ := s.auth.User(r)
	e := exception{Cluster: f.Cluster, Resource: f.Resource, Ident: f.Ident, Kind: f.Kind, Key: f.Key, Reason: r.PostFormValue("reason"), CreatedBy: u.Key()}
	// the finding's own cluster is good even when it left the file; "" would mean every cluster
	e, field, _ := checkException(e, []clusterConfig{{Name: f.Cluster}})
	if field != "" {
		s.renderError(w, r, http.StatusUnprocessableEntity)
		return
	}
	x, err := s.st.addException(r.Context(), e, s.now())
	if err != nil {
		s.fail(w, r, "add exception", err)
		return
	}
	auditException(x, "finding", f.ID)
	http.Redirect(w, r, back(r, "excepted"), http.StatusSeeOther)
}

type imagesData struct {
	List      string
	Cluster   string
	Clusters  []clusterConfig
	Images    []image
	Total     int
	Own       []string
	Unscanned []string // cluster: workload
	Pager     pager
}

func (s *server) handleImages(w http.ResponseWriter, r *http.Request) {
	s.imagePage(w, r, imagesAll, "images")
}

func (s *server) handleRebuild(w http.ResponseWriter, r *http.Request) {
	s.imagePage(w, r, imagesRebuild, "rebuild")
}

func (s *server) imagePage(w http.ResponseWriter, r *http.Request, list, nav string) {
	p := s.newPage(w, r)
	p.Nav = nav
	set := s.settings()
	d := imagesData{List: list, Cluster: s.clusterParam(r), Clusters: set.clusters, Own: set.own}
	page := pageParam(r)
	var err error
	if d.Images, d.Total, err = s.st.images(r.Context(), list, d.Cluster, set.own, pageRows, (page-1)*pageRows); err != nil {
		s.fail(w, r, "images", err)
		return
	}
	d.Pager = pages(page, d.Total, func(n int) string {
		return url.Values{"cluster": {d.Cluster}, "page": {strconv.Itoa(n)}}.Encode()
	})
	if list == imagesAll {
		last, err := s.st.lastCollections(r.Context())
		if err != nil {
			s.fail(w, r, "images", err)
			return
		}
		for _, c := range set.clusters {
			if d.Cluster == "" || d.Cluster == c.Name {
				for _, u := range last[c.Name].Unscanned {
					d.Unscanned = append(d.Unscanned, c.Name+": "+u)
				}
			}
		}
	}
	p.Data = d
	s.render(w, http.StatusOK, "images.html", p)
}

type benchmarksData struct {
	Cluster  string
	Clusters []clusterConfig
	Reports  []benchmark
	Nodes    []benchmark
}

func (s *server) handleBenchmarks(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "benchmarks"
	d := benchmarksData{Cluster: s.clusterParam(r), Clusters: s.settings().clusters}
	bs, err := s.st.benchmarks(r.Context(), d.Cluster)
	if err != nil {
		s.fail(w, r, "benchmarks", err)
		return
	}
	for _, b := range bs {
		if b.Node == "" {
			d.Reports = append(d.Reports, b)
		} else {
			d.Nodes = append(d.Nodes, b)
		}
	}
	p.Data = d
	s.render(w, http.StatusOK, "benchmarks.html", p)
}

type collectionsData struct {
	WorkerSeen  time.Time
	Collections []collection
	Total       int
	Jobs        []jobs.Job
	Pager       pager
}

func (s *server) handleCollections(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "collections"
	var (
		d   collectionsData
		err error
	)
	if d.WorkerSeen, err = s.st.jobs.WorkerLastSeen(); err != nil {
		s.fail(w, r, "worker", err)
		return
	}
	page := pageParam(r)
	if d.Collections, d.Total, err = s.st.collections(r.Context(), "", pageRows, (page-1)*pageRows); err != nil {
		s.fail(w, r, "collections", err)
		return
	}
	d.Pager = pages(page, d.Total, func(n int) string { return "page=" + strconv.Itoa(n) })
	if d.Jobs, err = s.st.jobs.Jobs(10); err != nil {
		s.fail(w, r, "jobs", err)
		return
	}
	p.Data = d
	s.render(w, http.StatusOK, "collections.html", p)
}

type exceptionsData struct {
	Exceptions []exception
	Clusters   []clusterConfig
	Kinds      []string
	Form       exception
	Error      string // a text key
}

func (s *server) handleExceptions(w http.ResponseWriter, r *http.Request) {
	// a group's link fills the form in; nothing is kept until a person gives the reason and sends it
	q := r.URL.Query()
	f := exception{Cluster: s.clusterParam(r), Kind: q.Get("kind"), Resource: q.Get("resource"), Ident: q.Get("ident")}
	if !slices.Contains(wire.Kinds, f.Kind) {
		f.Kind = ""
	}
	// a cluster that is not in the file must not become "every cluster"
	if max(len(f.Resource), len(f.Ident)) > wire.MaxName || q.Get("cluster") != f.Cluster {
		f = exception{}
	}
	s.renderExceptions(w, r, http.StatusOK, exceptionsData{Form: f})
}

func (s *server) renderExceptions(w http.ResponseWriter, r *http.Request, status int, d exceptionsData) {
	p := s.newPage(w, r)
	p.Nav = "exceptions"
	var err error
	if d.Exceptions, err = s.st.exceptions(r.Context()); err != nil {
		s.fail(w, r, "exceptions", err)
		return
	}
	d.Clusters, d.Kinds = s.settings().clusters, wire.Kinds
	p.Data = d
	s.render(w, status, "exceptions.html", p)
}

func (s *server) handleExceptionCreate(w http.ResponseWriter, r *http.Request) {
	u, _ := s.auth.User(r)
	e := exception{Cluster: r.PostFormValue("cluster"), Kind: r.PostFormValue("kind"), Resource: r.PostFormValue("resource"),
		Ident: r.PostFormValue("ident"), Reason: r.PostFormValue("reason"), CreatedBy: u.Key()}
	e, field, code := checkException(e, s.settings().clusters)
	if field != "" {
		s.renderExceptions(w, r, http.StatusUnprocessableEntity, exceptionsData{Form: e, Error: "exc_" + field + "_" + code})
		return
	}
	x, err := s.st.addException(r.Context(), e, s.now())
	if err != nil {
		s.fail(w, r, "add exception", err)
		return
	}
	auditException(x)
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

func (s *server) handleExceptionDelete(w http.ResponseWriter, r *http.Request) {
	id := rowID(r)
	if err := s.st.deleteException(r.Context(), id); errors.Is(err, errNotFound) {
		s.renderError(w, r, http.StatusNotFound)
		return
	} else if err != nil {
		s.fail(w, r, "delete exception", err)
		return
	}
	u, _ := s.auth.User(r)
	audit(u.Key(), "exception-delete", "exception", id)
	http.Redirect(w, r, "/exceptions", http.StatusSeeOther)
}

func ignoreAction(on bool) string {
	if on {
		return "ignore"
	}
	return "reopen"
}

// auditException logs a new exception with what it covers (extra: where it came from).
func auditException(e exception, extra ...any) {
	kv := append([]any{"exception", e.ID, "cluster", e.Cluster, "resource", e.Resource, "ident", e.Ident, "kind", e.Kind, "key", e.Key, "reason", e.Reason}, extra...)
	audit(e.CreatedBy, "exception-add", kv...)
}
