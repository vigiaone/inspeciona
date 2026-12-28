package main

import (
	"errors"
	"net/http"
	"slices"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// The API's reads: what the pages show, as JSON (openapi.yaml).

type apiCollection struct {
	ID          int64                     `json:"id"`
	Cluster     string                    `json:"cluster"`
	State       string                    `json:"state"`
	First       bool                      `json:"first_collection"`
	By          string                    `json:"created_by"`
	Collector   string                    `json:"collector"`
	StartedAt   *string                   `json:"started_at"`
	FinishedAt  *string                   `json:"finished_at"`
	Sources     map[string]wire.Source    `json:"sources"`
	NotRead     []string                  `json:"not_read"`
	Images      int                       `json:"images"`
	Open        int                       `json:"open"`
	Critical    int                       `json:"critical"`
	High        int                       `json:"high"`
	NewFindings int                       `json:"new_findings"`
	Gone        int                       `json:"gone"`
	Counts      map[string]map[string]int `json:"counts"`
	Unscanned   []string                  `json:"unscanned"`
	Error       string                    `json:"error"`
}

func apiCollectionOf(c collection) apiCollection {
	a := apiCollection{ID: c.ID, Cluster: c.Cluster, State: c.State, First: c.Seed, By: c.By, Collector: c.Collector, StartedAt: api.Time(c.Started),
		FinishedAt: api.Time(c.Finished), Sources: c.Sources, NotRead: []string{}, Images: c.Images, Open: c.Open, Critical: c.Critical, High: c.High,
		NewFindings: c.New, Gone: c.Gone, Counts: c.Counts, Unscanned: c.Unscanned, Error: c.Error}
	if c.Done() {
		a.NotRead = c.Missing()
	}
	if a.Sources == nil {
		a.Sources = map[string]wire.Source{}
	}
	if a.Counts == nil {
		a.Counts = map[string]map[string]int{}
	}
	if a.Unscanned == nil {
		a.Unscanned = []string{}
	}
	return a
}

type apiChange struct {
	Kind     string `json:"kind"`
	Resource string `json:"resource"`
	Findings int    `json:"findings"`
	Critical int    `json:"critical"`
	Fixable  int    `json:"fixable"`
}

func apiChanges(cs []change) []apiChange {
	out := []apiChange{}
	for _, c := range cs {
		out = append(out, apiChange(c))
	}
	return out
}

// apiGroupCount is how many things there are to solve (GET /groups).
type apiGroupCount struct {
	Total    int            `json:"total"`
	Critical int            `json:"critical"`
	ByKind   map[string]int `json:"by_kind"`
}

type apiCluster struct {
	Name       string                    `json:"name"`
	Last       *apiCollection            `json:"last_collection"`
	Groups     apiGroupCount             `json:"groups"`
	Open       int                       `json:"open"`
	New        int                       `json:"new"`
	BySeverity map[string]int            `json:"by_severity"`
	ByKind     map[string]map[string]int `json:"by_kind"`
	Rebuild    int                       `json:"to_rebuild"`
	Appeared   []apiChange               `json:"appeared"`
	Resolved   []apiChange               `json:"resolved"`
}

// GET /api/v1/summary
func (s *server) apiSummary(w http.ResponseWriter, r *http.Request) {
	vs, _, err := s.clusterViews(r.Context())
	if err != nil {
		s.apiFail(w, "summary", err)
		return
	}
	out := []apiCluster{}
	for _, v := range vs {
		c := apiCluster{Name: v.Name, Groups: apiGroupCount(v.Groups), Open: v.Count.Open, New: v.Count.New, BySeverity: v.Count.BySeverity, ByKind: v.Count.ByKind,
			Rebuild: v.Rebuild, Appeared: apiChanges(v.Appeared), Resolved: apiChanges(v.Resolved)}
		if c.Groups.ByKind == nil {
			c.Groups.ByKind = map[string]int{}
		}
		if v.Last.ID != 0 {
			l := apiCollectionOf(v.Last)
			c.Last = &l
		}
		out = append(out, c)
	}
	api.JSON(w, http.StatusOK, struct {
		Version  string       `json:"version"`
		Clusters []apiCluster `json:"clusters"`
	}{version, out})
}

type apiFinding struct {
	ID        int64   `json:"id"`
	Cluster   string  `json:"cluster"`
	Kind      string  `json:"kind"`
	Severity  string  `json:"severity"`
	Resource  string  `json:"resource"`
	Ident     string  `json:"ident"`
	Package   string  `json:"package"`
	Version   string  `json:"installed"`
	Fixed     string  `json:"fixed"`
	Title     string  `json:"title"`
	State     string  `json:"state"`
	Baseline  bool    `json:"baseline"`
	FirstSeen *string `json:"first_seen"`
	LastSeen  *string `json:"last_seen"`
	GoneAt    *string `json:"gone_at"`
	IgnoredBy string  `json:"ignored_by"`
}

func apiFindingOf(f finding) apiFinding {
	return apiFinding{ID: f.ID, Cluster: f.Cluster, Kind: f.Kind, Severity: f.Severity, Resource: f.Resource, Ident: f.Ident, Package: f.Package,
		Version: f.Version, Fixed: f.Fixed, Title: f.Title, State: f.State(), Baseline: f.Baseline, FirstSeen: api.Time(f.FirstSeen),
		LastSeen: api.Time(f.LastSeen), GoneAt: api.Time(f.GoneAt), IgnoredBy: f.IgnoredBy}
}

func badParam(w http.ResponseWriter, message string) {
	api.Error(w, http.StatusBadRequest, api.CodeBadParameter, message)
}

// listParams reads the page and ?cluster= of a list; it answers and says false when one is bad.
func (s *server) listParams(w http.ResponseWriter, r *http.Request) (api.Page, string, bool) {
	pg, err := api.ParsePage(r)
	if err != nil {
		badParam(w, err.Error())
		return pg, "", false
	}
	cl := r.URL.Query().Get("cluster")
	if cl != "" && !hasCluster(s.settings().clusters, cl) {
		badParam(w, "no such cluster")
		return pg, "", false
	}
	return pg, cl, true
}

// GET /api/v1/findings
func (s *server) apiFindings(w http.ResponseWriter, r *http.Request) {
	pg, cl, ok := s.listParams(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	ff := findingFilter{Cluster: cl, State: q.Get("state"), Kind: q.Get("kind"), Severity: q.Get("severity"), Query: q.Get("q"),
		Resource: q.Get("resource"), Ident: q.Get("ident"),
		New: q.Get("new") == "1", Fixable: q.Get("fixable") == "1", OpenedIn: number(q.Get("opened_in")), GoneIn: number(q.Get("gone_in"))}
	switch {
	case ff.State != "" && !slices.Contains(findingStates, ff.State):
		badParam(w, "state is open, ignored, excepted, gone or all")
		return
	case ff.Kind != "" && !slices.Contains(wire.Kinds, ff.Kind):
		badParam(w, "no such kind")
		return
	case ff.Severity != "" && !slices.Contains(wire.Severities, ff.Severity):
		badParam(w, "no such severity")
		return
	case max(len(ff.Resource), len(ff.Ident)) > wire.MaxName:
		badParam(w, "resource or ident is too long")
		return
	case len(ff.Query) > maxQuery:
		badParam(w, "q is too long")
		return
	}
	fs, total, err := s.st.findings(r.Context(), ff, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "findings", err)
		return
	}
	out := []apiFinding{}
	for _, f := range fs {
		out = append(out, apiFindingOf(f))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Findings []apiFinding `json:"findings"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiImage struct {
	Cluster   string      `json:"cluster"`
	Repo      string      `json:"repo"`
	Tag       string      `json:"tag"`
	Digest    string      `json:"digest"`
	OS        string      `json:"os"`
	Workloads []string    `json:"workloads"`
	Counts    wire.Counts `json:"counts"`
	OSFixable struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
	} `json:"os_fixable"`
	FirstSeen *string `json:"first_seen"`
	LastSeen  *string `json:"last_seen"`
}

// GET /api/v1/images
func (s *server) apiImages(w http.ResponseWriter, r *http.Request) {
	pg, cl, ok := s.listParams(w, r)
	if !ok {
		return
	}
	list := r.URL.Query().Get("list")
	if list == "" {
		list = imagesAll
	}
	if !slices.Contains(imageLists, list) {
		badParam(w, "list is all or rebuild")
		return
	}
	ms, total, err := s.st.images(r.Context(), list, cl, s.settings().own, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "images", err)
		return
	}
	out := []apiImage{}
	for _, m := range ms {
		a := apiImage{Cluster: m.Cluster, Repo: m.Repo, Tag: m.Tag, Digest: m.Digest, OS: m.OS, Workloads: m.Workloads,
			Counts:    wire.Counts{Critical: m.Critical, High: m.High, Medium: m.Medium, Low: m.Low, Unknown: m.Unknown},
			FirstSeen: api.Time(m.FirstSeen), LastSeen: api.Time(m.LastSeen)}
		a.OSFixable.Critical, a.OSFixable.High = m.OSCritical, m.OSHigh
		out = append(out, a)
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Images []apiImage `json:"images"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiBenchmark struct {
	Cluster string  `json:"cluster"`
	Name    string  `json:"name"`
	Node    string  `json:"node"`
	Pass    int     `json:"pass"`
	Fail    int     `json:"fail"`
	Warn    int     `json:"warn"`
	RunAt   *string `json:"run_at"`
}

// GET /api/v1/benchmarks
func (s *server) apiBenchmarks(w http.ResponseWriter, r *http.Request) {
	pg, cl, ok := s.listParams(w, r)
	if !ok {
		return
	}
	bs, err := s.st.benchmarks(r.Context(), cl)
	if err != nil {
		s.apiFail(w, "benchmarks", err)
		return
	}
	all := []apiBenchmark{}
	for _, b := range bs {
		all = append(all, apiBenchmark{b.Cluster, b.Name, b.Node, b.Pass, b.Fail, b.Warn, api.Time(b.RunAt)})
	}
	out, l := api.Window(all, pg)
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Benchmarks []apiBenchmark `json:"benchmarks"`
	}{version, l, out})
}

// GET /api/v1/collections
func (s *server) apiCollections(w http.ResponseWriter, r *http.Request) {
	pg, cl, ok := s.listParams(w, r)
	if !ok {
		return
	}
	cs, total, err := s.st.collections(r.Context(), cl, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "collections", err)
		return
	}
	out := []apiCollection{}
	for _, c := range cs {
		out = append(out, apiCollectionOf(c))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Collections []apiCollection `json:"collections"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiException struct {
	ID        int64   `json:"id"`
	Cluster   string  `json:"cluster"`
	Kind      string  `json:"kind"`
	Resource  string  `json:"resource"`
	Ident     string  `json:"ident"`
	One       bool    `json:"one_finding"`
	Reason    string  `json:"reason"`
	CreatedBy string  `json:"created_by"`
	CreatedAt *string `json:"created_at"`
}

// GET /api/v1/exceptions
func (s *server) apiExceptions(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		badParam(w, err.Error())
		return
	}
	es, err := s.st.exceptions(r.Context())
	if err != nil {
		s.apiFail(w, "exceptions", err)
		return
	}
	all := []apiException{}
	for _, e := range es {
		all = append(all, apiException{e.ID, e.Cluster, e.Kind, e.Resource, e.Ident, e.Key != "", e.Reason, e.CreatedBy, api.Time(e.CreatedAt)})
	}
	out, l := api.Window(all, pg)
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Exceptions []apiException `json:"exceptions"`
	}{version, l, out})
}

// POST /api/v1/findings/{id}/ignore: needs findings:write.
func (s *server) apiIgnore(w http.ResponseWriter, r *http.Request) { s.apiSetIgnored(w, r, true) }

// DELETE /api/v1/findings/{id}/ignore: needs findings:write.
func (s *server) apiReopen(w http.ResponseWriter, r *http.Request) { s.apiSetIgnored(w, r, false) }

func (s *server) apiSetIgnored(w http.ResponseWriter, r *http.Request, on bool) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.st.setIgnored(r.Context(), id, on, who(r), s.now())
	if errors.Is(err, errNotFound) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such finding")
		return
	}
	var f finding
	if err == nil {
		audit(who(r), ignoreAction(on), "finding", id)
		f, err = s.st.finding(r.Context(), id)
	}
	if err != nil {
		s.apiFail(w, "ignore", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version string     `json:"version"`
		Finding apiFinding `json:"finding"`
	}{version, apiFindingOf(f)})
}
