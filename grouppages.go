package main

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// What to solve (/groups) and what is inside one group (/problems), on the pages and in the API.

const topGroups = 10 // of each kind, when the page shows every kind

// groupSection is one kind's groups on the page.
type groupSection struct {
	Kind   string
	Total  int
	Groups []group
}

type groupsData struct {
	Cluster  string
	Kind     string
	Clusters []clusterConfig
	Kinds    []string
	Total    int
	Findings int
	Systems  []group
	Sections []groupSection
	Pager    pager
}

func (s *server) handleGroups(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "groups"
	set := s.settings()
	d := groupsData{Cluster: s.clusterParam(r), Clusters: set.clusters, Kinds: wire.Kinds}
	if k := r.URL.Query().Get("kind"); slices.Contains(wire.Kinds, k) {
		d.Kind = k
	}
	solve, systems, err := s.st.groups(r.Context(), d.Cluster, d.Kind, set.own)
	if err != nil {
		s.fail(w, r, "groups", err)
		return
	}
	d.Total, d.Systems = len(solve), systems
	byKind := map[string][]group{}
	for _, g := range solve {
		d.Findings += g.Findings
		byKind[g.Kind] = append(byKind[g.Kind], g)
	}
	for _, k := range wire.Kinds {
		gs := byKind[k]
		if len(gs) == 0 {
			continue
		}
		sec := groupSection{Kind: k, Total: len(gs)}
		if d.Kind == "" {
			sec.Groups = gs[:min(topGroups, len(gs))]
		} else {
			page := pageParam(r)
			from := min((page-1)*pageRows, len(gs))
			sec.Groups = gs[from:min(from+pageRows, len(gs))]
			d.Pager = pages(page, len(gs), func(n int) string {
				return url.Values{"cluster": {d.Cluster}, "kind": {d.Kind}, "page": {strconv.Itoa(n)}}.Encode()
			})
		}
		d.Sections = append(d.Sections, sec)
	}
	p.Data = d
	s.render(w, http.StatusOK, "groups.html", p)
}

type problemsData struct {
	Filter   findingFilter
	System   string
	Problems []problem
	Total    int
	Pager    pager
}

func (s *server) handleProblems(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "groups"
	q := r.URL.Query()
	d := problemsData{Filter: findingFilter{Cluster: s.clusterParam(r), Kind: wire.Vuln, Fixable: q.Get("fixable") == "1"}}
	if q.Get("kind") == wire.Secret {
		d.Filter.Kind = wire.Secret
	}
	if v := q.Get("resource"); len(v) <= wire.MaxName {
		d.Filter.Resource = v
	}
	if v := q.Get("system"); len(v) <= wire.MaxName {
		d.System = v
	}
	ps, err := s.st.problems(r.Context(), d.Filter, d.System)
	if err != nil {
		s.fail(w, r, "problems", err)
		return
	}
	page := pageParam(r)
	from := min((page-1)*pageRows, len(ps))
	d.Total, d.Problems = len(ps), ps[from:min(from+pageRows, len(ps))]
	d.Pager = pages(page, len(ps), func(n int) string {
		v := url.Values{"kind": {d.Filter.Kind}, "page": {strconv.Itoa(n)}}
		for k, x := range map[string]string{"cluster": d.Filter.Cluster, "resource": d.Filter.Resource, "system": d.System} {
			if x != "" {
				v.Set(k, x)
			}
		}
		if d.Filter.Fixable {
			v.Set("fixable", "1")
		}
		return v.Encode()
	})
	p.Data = d
	s.render(w, http.StatusOK, "problems.html", p)
}

type apiGroup struct {
	Cluster   string   `json:"cluster"`
	By        string   `json:"by"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Title     string   `json:"title"`
	Severity  string   `json:"severity"`
	Problems  int      `json:"problems"`
	Critical  int      `json:"critical"`
	High      int      `json:"high"`
	Fixable   int      `json:"fixable"`
	Findings  int      `json:"findings"`
	Resources int      `json:"resources"`
	Workloads []string `json:"workloads"`
	Systems   []string `json:"systems"`
	Own       bool     `json:"own"`
}

// GET /api/v1/groups
func (s *server) apiGroups(w http.ResponseWriter, r *http.Request) {
	pg, cl, ok := s.listParams(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	kind, list := q.Get("kind"), q.Get("list")
	switch {
	case kind != "" && !slices.Contains(wire.Kinds, kind):
		badParam(w, "no such kind")
		return
	case list != "" && list != "solve" && list != "systems":
		badParam(w, "list is solve or systems")
		return
	}
	gs, systems, err := s.st.groups(r.Context(), cl, kind, s.settings().own)
	if err != nil {
		s.apiFail(w, "groups", err)
		return
	}
	if list == "systems" {
		gs = systems
	}
	page, l := api.Window(gs, pg)
	out := []apiGroup{}
	for _, g := range page {
		by := "rule"
		if list == "systems" {
			by = "system"
		} else if g.ByImage() {
			by = "image"
		}
		out = append(out, apiGroup{g.Cluster, by, g.Kind, g.Name, g.Title, g.Severity, g.Problems, g.Critical, g.High, g.Fixable, g.Findings, g.Resources,
			append([]string{}, g.Workloads...), append([]string{}, g.Versions...), g.Own})
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Groups []apiGroup `json:"groups"`
	}{version, l, out})
}

type apiProblem struct {
	Kind      string   `json:"kind"`
	Ident     string   `json:"ident"`
	Severity  string   `json:"severity"`
	Title     string   `json:"title"`
	Packages  []string `json:"packages"`
	Fixed     []string `json:"fixed"`
	Resources []string `json:"resources"`
	Findings  int      `json:"findings"`
}

// GET /api/v1/problems
func (s *server) apiProblems(w http.ResponseWriter, r *http.Request) {
	pg, cl, ok := s.listParams(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	ff := findingFilter{Cluster: cl, Kind: q.Get("kind"), Severity: q.Get("severity"), Resource: q.Get("resource"), Ident: q.Get("ident"), Fixable: q.Get("fixable") == "1"}
	system := q.Get("system")
	switch {
	case ff.Kind != "" && !slices.Contains(wire.Kinds, ff.Kind):
		badParam(w, "no such kind")
		return
	case ff.Severity != "" && !slices.Contains(wire.Severities, ff.Severity):
		badParam(w, "no such severity")
		return
	case max(len(ff.Resource), len(ff.Ident), len(system)) > wire.MaxName:
		badParam(w, "resource, ident or system is too long")
		return
	}
	ps, err := s.st.problems(r.Context(), ff, system)
	if err != nil {
		s.apiFail(w, "problems", err)
		return
	}
	page, l := api.Window(ps, pg)
	out := []apiProblem{}
	for _, p := range page {
		out = append(out, apiProblem{p.Kind, p.Ident, p.Severity, p.Title, append([]string{}, p.Packages...), append([]string{}, p.Fixes...), p.Resources, p.Findings})
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Problems []apiProblem `json:"problems"`
	}{version, l, out})
}
