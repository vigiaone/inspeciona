// Package wire is what `inspeciona collect` sends and the panel receives (docs/decisions/0005): a
// collection is begun, filled with parts and finished. The types are the contract, held against
// openapi.yaml by the tests; Check is what the receiving side trusts.
package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Schema is the contract's version; a panel refuses one it does not know.
const Schema = 1

// Limits of one collection.
const (
	MaxPartBytes = 1 << 20 // one part's body
	MaxParts     = 1000    // parts in a collection
	MaxItems     = 5000    // items in a part
	MaxRows      = 5000    // vulnerabilities, checks, secrets or controls in one item
	MaxText      = 300     // runes kept of a text
	MaxName      = 400     // bytes of a name (an image, a resource)
	maxCount     = 1e9     // of anything counted
)

// Kinds of finding. Each is also a source: what the collector could read in full, or not.
const (
	Vuln       = "VULN"   // a known vulnerability in an image
	Secret     = "SECRET" // a secret inside an image
	Config     = "CONFIG" // a workload's configuration
	RBAC       = "RBAC"   // a role that gives too much
	Node       = "NODE"   // a CIS check of a node (kube-bench)
	Compliance = "COMPL"  // a control of a compliance report
)

// Kinds in the order the pages show them.
var Kinds = []string{Vuln, Secret, Config, RBAC, Node, Compliance}

// Severities, worst first. unknown is a vulnerability nobody has rated yet.
var Severities = []string{"critical", "high", "medium", "low", "unknown"}

// Begin opens a collection.
type Begin struct {
	Schema    int       `json:"schema"`
	Cluster   string    `json:"cluster"`
	StartedAt time.Time `json:"started_at"`
	Collector string    `json:"collector"` // the collector's version
	// Which vulnerabilities are listed one by one. When it changes, what appears because of it is
	// not news.
	Listed       []string `json:"listed"`
	UnknownScore float64  `json:"unknown_score"`
}

// Part is some of a collection's items.
type Part struct {
	Items []Item `json:"items"`
}

// Item is one thing seen; exactly one field is set. The same image or resource may come in
// several items (a long list is cut): their rows add up.
type Item struct {
	Image     *Image     `json:"image,omitempty"`
	Secrets   *Secrets   `json:"secrets,omitempty"`
	Resource  *Resource  `json:"resource,omitempty"`
	Benchmark *Benchmark `json:"benchmark,omitempty"`
}

// Counts are vulnerabilities by severity.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Add counts one more of a severity.
func (c *Counts) Add(severity string, n int) {
	switch severity {
	case "critical":
		c.Critical += n
	case "high":
		c.High += n
	case "medium":
		c.Medium += n
	case "low":
		c.Low += n
	default:
		c.Unknown += n
	}
}

// Image is one image in use: every severity counted, the worst ones listed.
type Image struct {
	Repo      string     `json:"repo"` // registry/path, no tag
	Tag       string     `json:"tag"`
	Digest    string     `json:"digest"`
	OS        string     `json:"os"`
	Workloads []Workload `json:"workloads"`
	Counts    Counts     `json:"counts"` // all of the image's, repeated in each of its items
	Vulns     []VulnRow  `json:"vulns"`
}

// Workload is where an image runs.
type Workload struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Job       bool   `json:"job,omitempty"` // a finished Job may keep an old image around
}

// VulnRow is one vulnerability of one package.
type VulnRow struct {
	ID       string `json:"id"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	Fixed    string `json:"fixed,omitempty"` // the version that fixes it
	Severity string `json:"severity"`
	Title    string `json:"title,omitempty"`
	OS       bool   `json:"os,omitempty"` // an OS package: rebuilding the image takes the fix
}

// Secrets are the secrets found in an image: never the text that matched. An image without any
// still comes, so what was there before can go away.
type Secrets struct {
	Repo string      `json:"repo"`
	Tag  string      `json:"tag"` // as the image's: with a tag in use not read, nothing is over
	Rows []SecretRow `json:"rows"`
}

// SecretRow is one secret: which rule, in which file.
type SecretRow struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Target   string `json:"target"`
}

// Resource is a workload, a role or another object with the checks it fails (none: it passed).
type Resource struct {
	Kind      string     `json:"kind"` // CONFIG or RBAC
	Namespace string     `json:"namespace"`
	Type      string     `json:"type"` // Deployment, Role...
	Name      string     `json:"name"`
	Checks    []CheckRow `json:"checks"`
}

// CheckRow is one failed check.
type CheckRow struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

// Benchmark is one run of a benchmark over the cluster (a compliance report) or one node
// (kube-bench), with the controls that did not pass.
type Benchmark struct {
	Name     string       `json:"name"`
	Node     string       `json:"node,omitempty"`
	RunAt    time.Time    `json:"run_at"`
	Pass     int          `json:"pass"`
	Fail     int          `json:"fail"`
	Warn     int          `json:"warn"`
	Controls []ControlRow `json:"controls"`
}

// ControlRow is one control that failed, or that a person has to check (warn).
type ControlRow struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Warn     bool   `json:"warn,omitempty"`
}

// Finish closes a collection: how many parts were sent, and which sources were read in full.
type Finish struct {
	Parts   int               `json:"parts"`
	Sources map[string]Source `json:"sources"` // by kind; a kind left out was not read
}

// Source is how reading one kind of report went.
type Source struct {
	OK      bool   `json:"ok"`
	Reports int    `json:"reports"`
	Totals  Counts `json:"totals"` // summed over the reports, as the operator counts them (an image used twice counts twice)
}

// Clean makes a text from the cluster safe to store and show: valid UTF-8, no control
// characters, at most MaxText runes.
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	n := 0
	for _, c := range s {
		if n == MaxText {
			b.WriteString("…")
			break
		}
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			c = ' '
		}
		b.WriteRune(c)
		n++
	}
	return b.String()
}

// Rows is how much of the panel's memory the part takes: its items and everything listed in them.
func (p Part) Rows() int {
	n := len(p.Items)
	for _, it := range p.Items {
		switch {
		case it.Image != nil:
			n += len(it.Image.Vulns) + len(it.Image.Workloads)
		case it.Secrets != nil:
			n += len(it.Secrets.Rows)
		case it.Resource != nil:
			n += len(it.Resource.Checks)
		case it.Benchmark != nil:
			n += len(it.Benchmark.Controls)
		}
	}
	return n
}

// Fit makes an item the panel takes out of one with an odd name in it: one refused name would
// stop the whole cluster's delivery. What only describes is shortened; what identifies keeps a
// hash of the original, so it stays the same finding every day.
func (it Item) Fit() {
	switch {
	case it.Image != nil:
		m := it.Image
		fit(true, &m.Repo)
		fit(false, &m.Tag, &m.Digest)
		m.OS = short(m.OS)
		for i := range m.Workloads {
			w := &m.Workloads[i]
			fit(true, &w.Kind, &w.Name)
			fit(false, &w.Namespace)
		}
		for i := range m.Vulns {
			v := &m.Vulns[i]
			fit(true, &v.ID, &v.Package)
			v.Version, v.Fixed = short(v.Version), short(v.Fixed)
		}
	case it.Secrets != nil:
		fit(true, &it.Secrets.Repo)
		fit(false, &it.Secrets.Tag)
		for i := range it.Secrets.Rows {
			fit(true, &it.Secrets.Rows[i].Rule)
		}
	case it.Resource != nil:
		fit(true, &it.Resource.Type, &it.Resource.Name)
		fit(false, &it.Resource.Namespace)
		for i := range it.Resource.Checks {
			fit(true, &it.Resource.Checks[i].ID)
		}
	case it.Benchmark != nil:
		fit(true, &it.Benchmark.Name)
		fit(false, &it.Benchmark.Node)
		for i := range it.Benchmark.Controls {
			fit(true, &it.Benchmark.Controls[i].ID)
		}
	}
}

func fit(needed bool, ss ...*string) {
	for _, s := range ss {
		if *s == "" && needed {
			*s = "?"
		}
		if optional(*s) != nil {
			h := sha256.Sum256([]byte(*s))
			*s = cutBytes(Clean(*s), MaxName-20) + "~" + hex.EncodeToString(h[:8])
		}
	}
}

func short(s string) string {
	if optional(s) == nil {
		return s
	}
	return cutBytes(Clean(s), MaxName)
}

// cutBytes is the start of s, at most n bytes, never half a character.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// Key is the stable identity of a finding within a cluster: the same thing found again has the
// same key. Changing what goes into it makes every stored finding new again: keep it as it is.
func Key(kind, resource string, ident ...string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + resource + "\x00" + strings.Join(ident, "\x00")))
	return hex.EncodeToString(h[:16])
}

// Path is how a resource is named on the pages and in exceptions: namespace/Type/name.
func (r Resource) Path() string {
	if r.Namespace == "" {
		return r.Type + "/" + r.Name
	}
	return r.Namespace + "/" + r.Type + "/" + r.Name
}

// Check refuses a part that breaks the contract, naming the item, never quoting its text.
func (p Part) Check() error {
	if len(p.Items) == 0 || len(p.Items) > MaxItems {
		return fmt.Errorf("a part has 1 to %d items", MaxItems)
	}
	for i, it := range p.Items {
		if err := it.check(); err != nil {
			return fmt.Errorf("item %d: %w", i, err)
		}
	}
	return nil
}

func (it Item) check() error {
	set := 0
	for _, on := range []bool{it.Image != nil, it.Secrets != nil, it.Resource != nil, it.Benchmark != nil} {
		if on {
			set++
		}
	}
	if set != 1 {
		return errors.New("has exactly one of image, secrets, resource, benchmark")
	}
	switch {
	case it.Image != nil:
		m := it.Image
		if err := names(m.Repo); err != nil {
			return err
		}
		if err := optional(m.Tag, m.Digest, m.OS); err != nil {
			return err
		}
		if len(m.Vulns) > MaxRows || len(m.Workloads) > MaxRows || m.Counts.bad() {
			return errors.New("image: too many rows, or a bad count")
		}
		for _, w := range m.Workloads {
			if err := names(w.Kind, w.Name); err != nil {
				return err
			}
			if err := optional(w.Namespace); err != nil {
				return err
			}
		}
		for _, v := range m.Vulns {
			if err := row(v.Severity, v.ID, v.Package); err != nil {
				return err
			}
			if err := optional(v.Version, v.Fixed); err != nil {
				return err
			}
		}
	case it.Secrets != nil:
		if err := names(it.Secrets.Repo); err != nil {
			return err
		}
		if err := optional(it.Secrets.Tag); err != nil {
			return err
		}
		if len(it.Secrets.Rows) > MaxRows {
			return errors.New("secrets: too many rows")
		}
		for _, s := range it.Secrets.Rows {
			if err := row(s.Severity, s.Rule); err != nil {
				return err
			}
		}
	case it.Resource != nil:
		r := it.Resource
		if r.Kind != Config && r.Kind != RBAC {
			return errors.New("resource: kind is CONFIG or RBAC")
		}
		if err := names(r.Type, r.Name); err != nil {
			return err
		}
		if err := optional(r.Namespace); err != nil {
			return err
		}
		if len(r.Checks) > MaxRows {
			return errors.New("resource: too many rows")
		}
		for _, c := range r.Checks {
			if err := row(c.Severity, c.ID); err != nil {
				return err
			}
		}
	default:
		b := it.Benchmark
		if err := names(b.Name); err != nil {
			return err
		}
		if err := optional(b.Node); err != nil {
			return err
		}
		if len(b.Controls) > MaxRows || badCount(b.Pass, b.Fail, b.Warn) {
			return errors.New("benchmark: too many rows, or a bad count")
		}
		for _, c := range b.Controls {
			if err := row(c.Severity, c.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c Counts) bad() bool {
	return badCount(c.Critical, c.High, c.Medium, c.Low, c.Unknown)
}

// badCount is a count below zero or that no cluster has (and an INTEGER column might not take).
func badCount(ns ...int) bool {
	return slices.Min(ns) < 0 || slices.Max(ns) > maxCount
}

// row checks a finding's severity and the names that identify it.
func row(severity string, idents ...string) error {
	if !slices.Contains(Severities, severity) {
		return errors.New("severity is critical, high, medium, low or unknown")
	}
	return names(idents...)
}

func names(ss ...string) error {
	for _, s := range ss {
		if s == "" {
			return errors.New("a name is empty")
		}
	}
	return optional(ss...)
}

// optional is for names that may be empty: identities, so refused rather than cleaned.
func optional(ss ...string) error {
	for _, s := range ss {
		if len(s) > MaxName || strings.ToValidUTF8(s, "") != s || strings.ContainsFunc(s, unicode.IsControl) {
			return errors.New("a name is too long, or has control characters")
		}
	}
	return nil
}

// Check refuses a finish that breaks the contract.
func (f Finish) Check() error {
	if f.Parts < 0 || f.Parts > MaxParts {
		return fmt.Errorf("parts is 0 to %d", MaxParts)
	}
	for k, s := range f.Sources {
		if !slices.Contains(Kinds, k) {
			return errors.New("sources: unknown kind")
		}
		if badCount(s.Reports) || s.Totals.bad() {
			return errors.New("sources: a bad count")
		}
	}
	return nil
}
