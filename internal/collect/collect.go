// Package collect turns the cluster's reports into a collection (internal/wire) and sends it to
// the panel in parts.
package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/kube"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// Options say which vulnerabilities are listed one by one; every severity is counted.
type Options struct {
	Severities   []string // critical, high...
	UnknownScore float64  // an unrated vulnerability with at least this CVSS score is listed (0: none)
}

// Result is a collection ready to send.
type Result struct {
	Items    []wire.Item
	Sources  map[string]wire.Source
	Problems map[string]error // by kind: why it was not read in full
}

// rowsPerItem keeps an item well below a part's limits.
const rowsPerItem = 400

// Read reads every source. One that fails is a problem of its own: the others still count, and
// the panel retires nothing of the kind that failed.
func Read(ctx context.Context, r kube.Reader, o Options) Result {
	res := Result{Sources: map[string]wire.Source{}, Problems: map[string]error{}}
	for _, s := range []struct {
		kind string
		read func() ([]wire.Item, wire.Source, error)
	}{
		{wire.Vuln, func() ([]wire.Item, wire.Source, error) { return images(ctx, r, o) }},
		{wire.Secret, func() ([]wire.Item, wire.Source, error) { return secrets(ctx, r) }},
		{wire.Config, func() ([]wire.Item, wire.Source, error) { return resources(ctx, r, wire.Config, kube.ConfigAudit) }},
		{wire.RBAC, func() ([]wire.Item, wire.Source, error) {
			return resources(ctx, r, wire.RBAC, kube.RBACAssessment, kube.ClusterRBAC)
		}},
		{wire.Node, func() ([]wire.Item, wire.Source, error) { return nodes(ctx, r) }},
		{wire.Compliance, func() ([]wire.Item, wire.Source, error) { return compliance(ctx, r) }},
	} {
		items, src, err := s.read()
		if err == nil && src.Reports == 0 {
			err = errors.New("no reports: not taken for a clean cluster")
		}
		for i := 0; err == nil && i < len(items); i++ {
			items[i].Fit()
			if err = (wire.Part{Items: items[i : i+1]}).Check(); err != nil {
				err = fmt.Errorf("the panel would refuse a report: %w", err)
			}
		}
		if err != nil {
			res.Problems[s.kind] = err
			res.Sources[s.kind] = wire.Source{Reports: src.Reports}
			continue // a half-read source is not sent
		}
		src.OK = true
		res.Sources[s.kind] = src
		res.Items = append(res.Items, items...)
	}
	return res
}

func severity(s string) string {
	s = strings.ToLower(s)
	if slices.Contains(wire.Severities, s) {
		return s
	}
	return "unknown"
}

func repoOf(r kube.Report) string {
	if s := r.Report.Registry.Server; s != "" {
		return s + "/" + r.Report.Artifact.Repository
	}
	return r.Report.Artifact.Repository
}

// tagOf cleans the operator's tag of an image pinned by digest: it holds the image's name, with
// the tag after a colon when there was one. Without a tag, the start of the digest stands for it.
func tagOf(tag, digest string) string {
	if i := strings.LastIndex(tag, ":"); i >= 0 {
		return tag[i+1:]
	}
	if tag == "" || strings.Contains(tag, "/") {
		return "@" + digest[:min(len(digest), 19)] // sha256: and 12 characters
	}
	return tag
}

var (
	rsHash  = regexp.MustCompile(`^(.+)-[bcdfghjklmnpqrstvwxz2456789]{6,10}$`) // the alphabet Kubernetes makes them from
	jobTime = regexp.MustCompile(`^(.+)-(\d{8,13})$`)                          // minutes (a CronJob's), seconds or milliseconds
)

// owner is the object a person knows: a ReplicaSet's Deployment, a scheduled Job's CronJob, a
// Job named by the time without it.
// Their names change on every rollout or run, and each would look like a new finding.
func owner(labels map[string]string, namespace string) wire.Workload {
	const p = "trivy-operator.resource."
	w := wire.Workload{Namespace: labels[p+"namespace"], Kind: labels[p+"kind"], Name: labels[p+"name"]}
	if w.Namespace == "" {
		w.Namespace = namespace
	}
	switch w.Kind {
	case "ReplicaSet":
		if m := rsHash.FindStringSubmatch(w.Name); m != nil {
			w.Kind, w.Name = "Deployment", m[1]
		}
	case "Job":
		w.Job = true
		if m := jobTime.FindStringSubmatch(w.Name); m != nil {
			if w.Name = m[1]; len(m[2]) <= 8 {
				w.Kind = "CronJob"
			} // else something else makes a Job per run, such as Velero's maintenance
		}
	}
	return w
}

func images(ctx context.Context, r kube.Reader, o Options) ([]wire.Item, wire.Source, error) {
	type row struct {
		hash     uint64 // of the vulnerability, the package and its version
		severity string
		listed   *wire.VulnRow
	}
	type report struct {
		path, name string
		image      wire.Image
		used       wire.Workload
		rows       []row
	}
	type image struct {
		wire.Image
		seen map[uint64]bool
	}
	var (
		src  wire.Source
		all  []report
		seed = maphash.MakeSeed()
	)
	latest := revisions{}
	err := r.Each(ctx, kube.Vulnerabilities, func(x kube.Report) error {
		src.Reports++
		a := x.Report.Artifact
		p := report{used: owner(x.Metadata.Labels, x.Metadata.Namespace), image: wire.Image{Repo: repoOf(x), Tag: tagOf(a.Tag, a.Digest), Digest: a.Digest,
			Vulns: []wire.VulnRow{}, OS: strings.TrimSpace(x.Report.OS.Family + " " + x.Report.OS.Name)}}
		p.path, p.name = revisionOf(p.used, x)
		for _, v := range x.Report.Vulnerabilities {
			sev := severity(v.Severity)
			src.Totals.Add(sev, 1)
			w := row{hash: maphash.String(seed, v.ID+"\x00"+v.Resource+"\x00"+v.Installed), severity: sev}
			if slices.Contains(o.Severities, sev) || sev == "unknown" && o.UnknownScore > 0 && v.Score >= o.UnknownScore {
				w.listed = &wire.VulnRow{ID: v.ID, Package: v.Resource, Version: v.Installed, Fixed: v.Fixed, Severity: sev,
					Title: wire.Clean(v.Title), OS: strings.HasPrefix(v.PURL, "pkg:deb/") || strings.HasPrefix(v.PURL, "pkg:apk/") || strings.HasPrefix(v.PURL, "pkg:rpm/")}
			}
			p.rows = append(p.rows, w)
		}
		latest.see(p.path, p.name, x.Metadata.Created)
		all = append(all, p)
		return nil
	})
	if err != nil {
		return nil, src, err
	}
	found := map[string]*image{}
	for _, p := range all {
		if latest[p.path].name != p.name {
			continue
		}
		id := p.image.Repo + "\x00" + p.image.Tag // the panel's identity too: a tag pushed again is the same image
		m := found[id]
		if m == nil {
			m = &image{Image: p.image, seen: map[uint64]bool{}}
			found[id] = m
		}
		if p.used.Kind != "" && p.used.Name != "" && !slices.Contains(m.Workloads, p.used) {
			m.Workloads = append(m.Workloads, p.used)
		}
		for _, v := range p.rows {
			if m.seen[v.hash] {
				continue
			}
			m.seen[v.hash] = true
			m.Counts.Add(v.severity, 1)
			if v.listed != nil {
				m.Vulns = append(m.Vulns, *v.listed)
			}
		}
	}
	var out []wire.Item
	for _, id := range slices.Sorted(maps.Keys(found)) {
		m := found[id].Image
		slices.SortFunc(m.Workloads, func(a, b wire.Workload) int {
			return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
		})
		for _, vs := range cut(m.Vulns) {
			p := m
			p.Vulns = vs
			out = append(out, wire.Item{Image: &p})
		}
	}
	return out, src, nil
}

// cut splits rows in groups of rowsPerItem; no rows are one empty group (the item still counts).
func cut[T any](rows []T) [][]T {
	if len(rows) == 0 {
		return [][]T{{}}
	}
	return slices.Collect(slices.Chunk(rows, rowsPerItem))
}

// revisions picks each object's latest revision. The operator keeps the reports of a Deployment's
// old ReplicaSets (and a CronJob's old Jobs) as long as those exist: counted with the current one,
// nothing fixed would ever go away.
type revisions map[string]struct {
	name string
	at   time.Time
}

func (rv revisions) see(path, name string, at time.Time) {
	if old, ok := rv[path]; !ok || at.After(old.at) || at.Equal(old.at) && name > old.name {
		rv[path] = struct {
			name string
			at   time.Time
		}{name, at}
	}
}

// revisionOf is the object a report is about and which revision of it.
func revisionOf(w wire.Workload, x kube.Report) (path, name string) {
	if w.Name == "" { // it does not say: a report on its own
		return x.Metadata.Namespace + "/" + x.Metadata.Name, x.Metadata.Name
	}
	return w.Namespace + "/" + w.Kind + "/" + w.Name, x.Metadata.Labels[labelName]
}

const labelName = "trivy-operator.resource.name"

func secrets(ctx context.Context, r kube.Reader) ([]wire.Item, wire.Source, error) {
	type report struct {
		path, name string
		image      [2]string // repo and tag
		rows       []wire.SecretRow
	}
	var (
		src wire.Source
		all []report
	)
	latest := revisions{}
	err := r.Each(ctx, kube.Secrets, func(x kube.Report) error {
		src.Reports++
		w := owner(x.Metadata.Labels, x.Metadata.Namespace)
		path, name := revisionOf(w, x)
		p := report{path: path, name: name, image: [2]string{repoOf(x), tagOf(x.Report.Artifact.Tag, x.Report.Artifact.Digest)}}
		for _, s := range x.Report.Secrets {
			sev := severity(s.Severity)
			src.Totals.Add(sev, 1)
			p.rows = append(p.rows, wire.SecretRow{Rule: s.Rule, Severity: sev, Title: wire.Clean(s.Title), Target: wire.Clean(s.Target)})
		}
		latest.see(p.path, p.name, x.Metadata.Created)
		all = append(all, p)
		return nil
	})
	if err != nil {
		return nil, src, err
	}
	found := map[[2]string][]wire.SecretRow{}
	for _, p := range all {
		if latest[p.path].name != p.name {
			continue
		}
		if found[p.image] == nil {
			found[p.image] = []wire.SecretRow{}
		}
		for _, s := range p.rows {
			if !slices.ContainsFunc(found[p.image], func(y wire.SecretRow) bool { return y.Rule == s.Rule && y.Target == s.Target }) {
				found[p.image] = append(found[p.image], s)
			}
		}
	}
	var out []wire.Item
	for _, m := range slices.SortedFunc(maps.Keys(found), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
		for _, rows := range cut(found[m]) {
			out = append(out, wire.Item{Secrets: &wire.Secrets{Repo: m[0], Tag: m[1], Rows: rows}})
		}
	}
	return out, src, nil
}

func resources(ctx context.Context, r kube.Reader, kind string, lists ...string) ([]wire.Item, wire.Source, error) {
	var src wire.Source
	latest := revisions{}
	found := map[string]*wire.Resource{} // by path and revision
	for _, list := range lists {
		n := src.Reports
		if err := r.Each(ctx, list, func(x kube.Report) error {
			src.Reports++
			w := owner(x.Metadata.Labels, x.Metadata.Namespace)
			// a name that is no valid label value (system:node...) goes in an annotation
			w.Name = cmp.Or(w.Name, x.Metadata.Annotations[labelName], x.Metadata.Name)
			o := wire.Resource{Kind: kind, Namespace: w.Namespace, Type: cmp.Or(w.Kind, "Object"), Name: w.Name, Checks: []wire.CheckRow{}}
			for _, c := range x.Report.Checks {
				if c.Success {
					continue
				}
				sev := severity(c.Severity)
				src.Totals.Add(sev, 1)
				if !slices.ContainsFunc(o.Checks, func(y wire.CheckRow) bool { return y.ID == c.ID }) {
					o.Checks = append(o.Checks, wire.CheckRow{ID: c.ID, Severity: sev, Title: wire.Clean(c.Title)})
				}
			}
			latest.see(o.Path(), x.Metadata.Name, x.Metadata.Created)
			found[o.Path()+"\x00"+x.Metadata.Name] = &o
			return nil
		}); err != nil {
			return nil, src, fmt.Errorf("%s: %w", list, err)
		}
		if src.Reports == n {
			return nil, src, fmt.Errorf("%s: no reports", list)
		}
	}
	var out []wire.Item
	for _, path := range slices.Sorted(maps.Keys(latest)) {
		out = append(out, wire.Item{Resource: found[path+"\x00"+latest[path].name]})
	}
	return out, src, nil
}

func compliance(ctx context.Context, r kube.Reader) ([]wire.Item, wire.Source, error) {
	var (
		src wire.Source
		out []wire.Item
	)
	err := r.Each(ctx, kube.Compliance, func(x kube.Report) error {
		if x.Status.Summary == nil {
			return errors.New("a compliance report has no result yet")
		}
		src.Reports++
		b := wire.Benchmark{Name: x.Metadata.Name, RunAt: x.Status.Updated, Pass: x.Status.Summary.Pass, Fail: x.Status.Summary.Fail, Controls: []wire.ControlRow{}}
		for _, c := range x.Status.SummaryReport.Controls {
			if c.Fail > 0 {
				sev := severity(c.Severity)
				src.Totals.Add(sev, 1)
				b.Controls = append(b.Controls, wire.ControlRow{ID: c.ID, Severity: sev, Title: wire.Clean(c.Name)})
			}
		}
		if b.Pass+b.Fail == 0 || len(b.Controls) < b.Fail {
			return errors.New("a compliance report does not name every control that failed")
		}
		out = append(out, wire.Item{Benchmark: &b})
		return nil
	})
	return out, src, err
}

// nodes: kube-bench gives no severity. A failed check is high; a warn is one it cannot decide and
// a person has to look at, low.
func nodes(ctx context.Context, r kube.Reader) ([]wire.Item, wire.Source, error) {
	bs, err := r.Benchmarks(ctx)
	if err != nil {
		return nil, wire.Source{}, err
	}
	src := wire.Source{Reports: len(bs)}
	var out []wire.Item
	for _, x := range bs {
		b := wire.Benchmark{Name: "kube-bench", Node: x.Node, RunAt: x.Run, Pass: x.Totals.Pass, Fail: x.Totals.Fail, Warn: x.Totals.Warn, Controls: []wire.ControlRow{}}
		add := func(id, status, desc string) {
			c := wire.ControlRow{ID: id, Severity: "high", Title: wire.Clean(desc)}
			switch status {
			case "FAIL":
			case "WARN":
				c.Severity, c.Warn = "low", true
			default:
				return
			}
			src.Totals.Add(c.Severity, 1)
			b.Controls = append(b.Controls, c)
		}
		for _, c := range x.Checks {
			add(c.ID, c.Status, c.Desc)
		}
		for _, c := range x.Controls {
			for _, t := range c.Tests {
				for _, y := range t.Results {
					add(y.ID, y.Status, y.Desc)
				}
			}
		}
		warned := 0
		for _, c := range b.Controls {
			if c.Warn {
				warned++
			}
		}
		if !x.Ran() || warned < b.Warn || len(b.Controls)-warned < b.Fail {
			return nil, src, errors.New("a kube-bench result is empty, or does not name every check that did not pass")
		}
		out = append(out, wire.Item{Benchmark: &b})
	}
	return out, src, nil
}

// Parts groups the items in bodies of at most size bytes, already encoded.
func Parts(items []wire.Item, size int) ([][]byte, error) {
	var (
		out [][]byte
		buf bytes.Buffer
		n   int
	)
	flush := func() {
		if n > 0 {
			buf.WriteString("]}")
			out = append(out, bytes.Clone(buf.Bytes()))
		}
		buf.Reset()
		n = 0
	}
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, err
		}
		if n > 0 && (buf.Len()+len(b)+3 > size || n == wire.MaxItems) {
			flush()
		}
		if n == 0 {
			buf.WriteString(`{"items":[`)
		} else {
			buf.WriteByte(',')
		}
		buf.Write(b)
		n++
	}
	flush()
	if len(out) > wire.MaxParts {
		return nil, fmt.Errorf("the collection has %d parts, more than %d", len(out), wire.MaxParts)
	}
	return out, nil
}

// PartSize is the size of the parts sent: well below what the panel and the proxies take.
const PartSize = 200 << 10

// Sender sends a collection. The token goes only to URL, never to a redirect.
type Sender struct {
	URL     string // the panel's base address
	Token   string
	Version string
	Client  *http.Client
	Wait    time.Duration // before the first retry, doubled each time; default 2 s
}

const tries = 5

// Send begins a collection, sends its parts and finishes it. Each step may be repeated: the
// panel takes the same part twice, and the same finish.
func (s *Sender) Send(ctx context.Context, cluster string, started time.Time, o Options, res Result) (id int64, parts int, err error) {
	bodies, err := Parts(res.Items, PartSize)
	if err != nil {
		return 0, 0, err
	}
	begin, err := json.Marshal(wire.Begin{Schema: wire.Schema, Cluster: cluster, StartedAt: started.UTC(), Collector: s.Version, Listed: o.Severities, UnknownScore: o.UnknownScore})
	if err != nil {
		return 0, 0, err
	}
	var ans struct {
		Collection struct {
			ID int64 `json:"id"`
		} `json:"collection"`
	}
	if err := s.post(ctx, "/api/v1/collections", begin, &ans); err != nil {
		return 0, 0, fmt.Errorf("begin: %w", err)
	}
	id = ans.Collection.ID
	base := fmt.Sprintf("/api/v1/collections/%d", id)
	for i, b := range bodies {
		if err := s.post(ctx, fmt.Sprintf("%s/items?part=%d", base, i+1), b, nil); err != nil {
			return id, i, fmt.Errorf("part %d of %d: %w", i+1, len(bodies), err)
		}
	}
	end, err := json.Marshal(wire.Finish{Parts: len(bodies), Sources: res.Sources})
	if err != nil {
		return id, len(bodies), err
	}
	if err := s.post(ctx, base+"/finish", end, nil); err != nil {
		return id, len(bodies), fmt.Errorf("finish: %w", err)
	}
	return id, len(bodies), nil
}

func (s *Sender) post(ctx context.Context, path string, body []byte, into any) error {
	wait := s.Wait
	if wait <= 0 {
		wait = 2 * time.Second
	}
	var last error
	for try := range tries {
		if try > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			wait *= 2
		}
		again, err := s.once(ctx, path, body, into)
		if err == nil {
			return nil
		}
		if last = err; !again {
			break
		}
	}
	return last
}

// once posts and says whether trying again may help: the network, a 429 or a 5xx.
func (s *Sender) once(ctx context.Context, path string, body []byte, into any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("User-Agent", "inspeciona/"+s.Version)
	c := http.Client{Timeout: 60 * time.Second}
	if s.Client != nil {
		c = *s.Client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		return true, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode/100 != 2 {
		var p struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &p) // a proxy's page has no JSON: the status is enough
		return res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500,
			fmt.Errorf("the panel answered %d %s %s", res.StatusCode, wire.Clean(p.Error), wire.Clean(p.Message))
	}
	if into == nil {
		return false, nil
	}
	return false, json.Unmarshal(b, into)
}
