package main

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// The open findings gathered by what a person does about them (docs/decisions/0010). Nothing here
// is stored: a finding stays one CVE, package and image.

// group is one thing to solve: an image with all of its CVEs (VULN, SECRET), a rule with every
// resource that breaks it (the other kinds), or a system shared by several images.
type group struct {
	Cluster   string
	Kind      string
	Name      string // the image, the rule, or the system ("debian 13")
	Title     string // a rule's
	Severity  string // the worst
	Problems  int    // different CVEs or rules
	Critical  int    // problems whose worst finding is critical
	High      int
	Fixable   int      // problems with a version that fixes them
	Findings  int      // the findings gathered here
	Resources int      // images or resources with it
	Workloads []string // what runs these images
	Versions  []string // the exact systems of these images
	Own       bool     // one of our own images
	osFixable bool
}

// Action is a text key: what solves an image or a system ("" when the rule itself says it).
func (g group) Action() string {
	switch {
	case g.Kind == wire.Secret:
		return "act_secret"
	case g.Kind != wire.Vuln:
		return ""
	case g.Fixable == 0:
		return "act_wait"
	case g.Own && g.osFixable:
		return "act_rebuild"
	case g.Own:
		return "act_deps"
	}
	return "act_update"
}

// ByImage tells the kinds gathered by image from the ones gathered by rule.
func (g group) ByImage() bool { return byImage(g.Kind) }

func byImage(kind string) bool { return kind == wire.Vuln || kind == wire.Secret }

// problem is one CVE or rule, whatever the number of packages and images it is in.
type problem struct {
	Kind      string
	Ident     string
	Severity  string
	Title     string
	Packages  []string // or the files of a secret
	Fixes     []string // the versions that fix it
	Resources []string
	Findings  int
}

func (p problem) URL() string { return finding{Kind: p.Kind, Ident: p.Ident}.URL() }

// openRow is a finding with what the grouping needs.
type openRow struct {
	Cluster, Kind, Severity, Resource, Ident, Package, Fixed, Title string
	OS                                                              bool
}

func (s *store) openRows(ctx context.Context, ff findingFilter) ([]openRow, error) {
	where, args := ff.where()
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT f.cluster, f.kind, f.severity, f.resource, f.ident, f.package, f.fixed, f.title, f.os_package FROM findings f`+where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []openRow{}
	for rows.Next() {
		var (
			r  openRow
			os int
		)
		if err := rows.Scan(&r.Cluster, &r.Kind, &r.Severity, &r.Resource, &r.Ident, &r.Package, &r.Fixed, &r.Title, &os); err != nil {
			return nil, err
		}
		r.OS = os == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// imageKey names an image of a cluster without its tag, as the findings do.
type imageKey struct{ cluster, repo string }

// imageUse is what the images table knows of every tag in use of an image.
type imageUse struct {
	systems   map[string]set // the exact systems of its tags, by release
	workloads set
}

func (s *store) imageUses(ctx context.Context) (map[imageKey]imageUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cluster, repo, os, workloads FROM images WHERE gone_at IS NULL ORDER BY cluster, repo, tag`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[imageKey]imageUse{}
	for rows.Next() {
		var (
			k         imageKey
			os, where string
		)
		if err := rows.Scan(&k.cluster, &k.repo, &os, &where); err != nil {
			return nil, err
		}
		u, ok := out[k]
		if !ok {
			u = imageUse{map[string]set{}, set{}}
			out[k] = u
		}
		if os != "" {
			rel := baseRelease(os)
			if u.systems[rel] == nil {
				u.systems[rel] = set{}
			}
			u.systems[rel].add(os)
		}
		u.workloads.add(lines(where)...)
	}
	return out, rows.Err()
}

// set keeps different values; its cost does not grow with what it already holds.
type set map[string]struct{}

func (s set) add(vs ...string) {
	for _, v := range vs {
		if v != "" {
			s[v] = struct{}{}
		}
	}
}

func (s set) sorted() []string { return slices.Sorted(maps.Keys(s)) }

// majorOnly are the systems whose point releases replace one another: Debian 13.7 becomes 13.8 by
// updating. In the others (Alpine 3.24, Ubuntu 24.04, SLES 15.7) the second number is a release of
// its own.
var majorOnly = []string{"debian", "redhat", "centos", "rocky", "alma", "oracle", "amazon"}

// baseRelease is a system without its point release: "debian 13.8" is "debian 13".
func baseRelease(system string) string {
	f := strings.Fields(system)
	if len(f) < 2 {
		return system
	}
	n := 2
	if slices.Contains(majorOnly, f[0]) {
		n = 1
	}
	v := strings.Split(f[1], ".")
	return f[0] + " " + strings.Join(v[:min(n, len(v))], ".")
}

// severityOrder is worstFirst's: an unrated vulnerability is listed only for its high score.
func severityOrder(s string) int {
	if i := slices.Index([]string{"critical", "high", "unknown", "medium", "low"}, s); i >= 0 {
		return i
	}
	return 5
}

// gathering is a group being counted.
type gathering struct {
	group
	worst     map[string]string // a problem's worst severity
	fixed     set
	resources set
	workloads set
	versions  set
}

// add counts a finding. What is known of its image is merged once, not at each of its findings;
// only names a release when the group is one.
func (g *gathering) add(r openRow, u imageUse, only string) {
	g.Findings++
	if w, ok := g.worst[r.Ident]; !ok || severityOrder(r.Severity) < severityOrder(w) {
		g.worst[r.Ident] = r.Severity
	}
	if g.Severity == "" || severityOrder(r.Severity) < severityOrder(g.Severity) {
		g.Severity = r.Severity
	}
	if r.Fixed != "" {
		g.fixed.add(r.Ident)
		g.osFixable = g.osFixable || r.OS
	}
	if _, ok := g.resources[r.Resource]; ok {
		return
	}
	g.resources.add(r.Resource)
	maps.Copy(g.workloads, u.workloads)
	for rel, exact := range u.systems {
		if only == "" || rel == only {
			maps.Copy(g.versions, exact)
		}
	}
}

func (g *gathering) done() group {
	g.Problems, g.Fixable, g.Resources = len(g.worst), len(g.fixed), len(g.resources)
	for _, s := range g.worst {
		switch s {
		case "critical":
			g.Critical++
		case "high":
			g.High++
		}
	}
	g.Workloads, g.Versions = g.workloads.sorted(), g.versions.sorted()
	return g.group
}

// groups gathers the open findings of a cluster ("" = all) and kind ("" = all). The first list is
// what there is to solve: each finding is in exactly one of its groups. The second looks at the
// same vulnerabilities another way: the packages of a system that two images or more share.
func (s *store) groups(ctx context.Context, cluster, kind string, own []string) (solve, systems []group, err error) {
	rows, err := s.openRows(ctx, findingFilter{Cluster: cluster, Kind: kind})
	if err != nil {
		return nil, nil, err
	}
	uses, err := s.imageUses(ctx)
	if err != nil {
		return nil, nil, err
	}
	type key struct{ cluster, kind, name string }
	all, shared := map[key]*gathering{}, map[key]*gathering{}
	at := func(m map[key]*gathering, k key) *gathering {
		g := m[k]
		if g == nil {
			g = &gathering{group: group{Cluster: k.cluster, Kind: k.kind, Name: k.name}, worst: map[string]string{}, fixed: set{},
				resources: set{}, workloads: set{}, versions: set{}}
			m[k] = g
		}
		return g
	}
	for i, r := range rows {
		if i%4096 == 0 && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !byImage(r.Kind) {
			g := at(all, key{r.Cluster, r.Kind, r.Ident})
			g.Title = cmp.Or(g.Title, r.Title)
			g.add(r, imageUse{}, "")
			continue
		}
		u := uses[imageKey{r.Cluster, r.Resource}]
		g := at(all, key{r.Cluster, r.Kind, r.Resource})
		g.Own = slices.ContainsFunc(own, func(p string) bool { return strings.HasPrefix(r.Resource, p) })
		g.add(r, u, "")
		if r.Kind != wire.Vuln || !r.OS {
			continue
		}
		// an image with tags on two releases counts in both: a finding does not say its tag
		for rel := range u.systems {
			at(shared, key{r.Cluster, r.Kind, rel}).add(r, u, rel)
		}
	}
	solve, systems = []group{}, []group{}
	for _, g := range all {
		solve = append(solve, g.done())
	}
	for _, g := range shared {
		if len(g.resources) > 1 {
			systems = append(systems, g.done())
		}
	}
	slices.SortFunc(solve, compareGroups)
	slices.SortFunc(systems, compareGroups)
	return solve, systems, nil
}

// compareGroups: the worst first, then the one that holds more.
func compareGroups(a, b group) int {
	return cmp.Or(severityOrder(a.Severity)-severityOrder(b.Severity), b.Critical-a.Critical, b.High-a.High, b.Problems-a.Problems,
		b.Resources-a.Resources, strings.Compare(a.Cluster, b.Cluster), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
}

// groupCount is how many things a cluster has to solve.
type groupCount struct {
	Total    int
	Critical int // with something critical
	ByKind   map[string]int
}

func countGroups(gs []group) map[string]groupCount {
	out := map[string]groupCount{}
	for _, g := range gs {
		c := out[g.Cluster]
		if c.ByKind == nil {
			c.ByKind = map[string]int{}
		}
		c.Total++
		c.ByKind[g.Kind]++
		if g.Severity == "critical" {
			c.Critical++
		}
		out[g.Cluster] = c
	}
	return out
}

// problems are the findings of a filter by CVE or rule, the worst first and, of these, the ones
// with a fix. system ("debian 13") keeps the system packages of the images on it.
func (s *store) problems(ctx context.Context, ff findingFilter, system string) ([]problem, error) {
	rows, err := s.openRows(ctx, ff)
	if err != nil {
		return nil, err
	}
	var uses map[imageKey]imageUse
	if system != "" {
		if uses, err = s.imageUses(ctx); err != nil {
			return nil, err
		}
	}
	type key struct{ kind, ident string }
	type gathered struct {
		problem
		packages, fixes, resources set
	}
	by := map[key]*gathered{}
	for i, r := range rows {
		if i%4096 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if system != "" && (r.Kind != wire.Vuln || !r.OS || uses[imageKey{r.Cluster, r.Resource}].systems[system] == nil) {
			continue
		}
		k := key{r.Kind, r.Ident}
		p := by[k]
		if p == nil {
			p = &gathered{problem{Kind: r.Kind, Ident: r.Ident, Severity: r.Severity, Title: r.Title}, set{}, set{}, set{}}
			by[k] = p
		}
		if severityOrder(r.Severity) < severityOrder(p.Severity) {
			p.Severity = r.Severity
		}
		p.Title = cmp.Or(p.Title, r.Title)
		p.packages.add(r.Package)
		p.fixes.add(r.Fixed)
		p.resources.add(r.Resource)
		p.Findings++
	}
	out := []problem{}
	for _, p := range by {
		p.Packages, p.Fixes, p.Resources = p.packages.sorted(), p.fixes.sorted(), p.resources.sorted()
		out = append(out, p.problem)
	}
	slices.SortFunc(out, func(a, b problem) int {
		return cmp.Or(severityOrder(a.Severity)-severityOrder(b.Severity), min(len(b.Fixes), 1)-min(len(a.Fixes), 1), len(b.Resources)-len(a.Resources),
			strings.Compare(a.Kind, b.Kind), strings.Compare(b.Ident, a.Ident))
	})
	return out, nil
}
