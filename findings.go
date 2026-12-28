package main

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// Finding states, as the pages and the API name them. "excepted" is an open finding that an
// exception covers: expected, not worth a look.
const (
	stateOpen     = "open"
	stateIgnored  = "ignored"
	stateExcepted = "excepted"
	stateGone     = "gone"
	stateAll      = "all"
)

var findingStates = []string{stateOpen, stateIgnored, stateExcepted, stateGone, stateAll}

// finding is one row of findings, as shown.
type finding struct {
	ID        int64
	Cluster   string
	Key       string
	Kind      string
	Severity  string
	Resource  string // an image (no tag), namespace/Type/name, a node or a benchmark
	Ident     string // the CVE, the check, the rule or the control
	Package   string // the package, or the file of a secret
	Version   string
	Fixed     string // the version that fixes it
	Title     string
	FirstSeen time.Time
	LastSeen  time.Time
	GoneAt    time.Time
	Baseline  bool
	IgnoredAt time.Time
	IgnoredBy string
	Excepted  bool
}

func (f finding) State() string {
	switch {
	case !f.GoneAt.IsZero():
		return stateGone
	case !f.IgnoredAt.IsZero():
		return stateIgnored
	case f.Excepted:
		return stateExcepted
	}
	return stateOpen
}

// The whole id, so what a collector sent never picks another page of the site.
var (
	cveID  = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	ghsaID = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)
)

// URL is where the vulnerability is described ("" for anything else).
func (f finding) URL() string {
	switch {
	case f.Kind != wire.Vuln:
	case cveID.MatchString(f.Ident):
		return "https://nvd.nist.gov/vuln/detail/" + f.Ident
	case ghsaID.MatchString(f.Ident):
		return "https://github.com/advisories/" + f.Ident
	}
	return ""
}

// severityRank orders severities, 0 the worst.
func severityRank(s string) int {
	if i := slices.Index(wire.Severities, s); i >= 0 {
		return i
	}
	return len(wire.Severities)
}

// covers is the SQL test for "exception e covers finding f". An exception names one finding (finding_key),
// or an image/resource (exact, or everything under it when it ends in /) and/or a CVE or check,
// and optionally a kind and a cluster.
const covers = `(e.cluster = '' OR e.cluster = f.cluster) AND (e.kind = '' OR e.kind = f.kind)
  AND (e.finding_key = '' OR e.finding_key = f.key) AND (e.ident = '' OR e.ident = f.ident)
  AND (e.resource = '' OR e.resource = f.resource OR (substr(e.resource, length(e.resource), 1) = '/' AND substr(f.resource, 1, length(e.resource)) = e.resource))`

const excepted = `EXISTS (SELECT 1 FROM exceptions e WHERE ` + covers + `)`

const isOpen = `f.gone_at IS NULL AND f.ignored_at IS NULL AND NOT ` + excepted

// findingFilter selects findings for a page or the API.
type findingFilter struct {
	Cluster  string
	State    string // one of findingStates; "" = open
	Kind     string
	Severity string
	Resource string // exactly this image or resource
	Ident    string // exactly this CVE or check
	Query    string // part of the resource, the CVE or check, or the package
	New      bool   // only what was news (not baseline)
	Fixable  bool   // only with a version that fixes it
	OpenedIn int64  // only what this collection opened
	GoneIn   int64  // only what this collection retired
}

func (ff findingFilter) where() (string, []any) {
	var (
		conds []string
		args  []any
	)
	add := func(cond string, a ...any) { conds, args = append(conds, cond), append(args, a...) }
	switch ff.State {
	case stateIgnored:
		add(`f.gone_at IS NULL AND f.ignored_at IS NOT NULL`)
	case stateExcepted:
		add(`f.gone_at IS NULL AND f.ignored_at IS NULL AND ` + excepted)
	case stateGone:
		add(`f.gone_at IS NOT NULL`)
	case stateAll:
	default:
		add(isOpen)
	}
	if ff.Cluster != "" {
		add(`f.cluster = ?`, ff.Cluster)
	}
	if ff.Kind != "" {
		add(`f.kind = ?`, ff.Kind)
	}
	if ff.Severity != "" {
		add(`f.severity = ?`, ff.Severity)
	}
	if ff.Resource != "" {
		add(`f.resource = ?`, ff.Resource)
	}
	if ff.Ident != "" {
		add(`f.ident = ?`, ff.Ident)
	}
	if ff.Query != "" {
		like := "%" + strings.NewReplacer(`!`, `!!`, `%`, `!%`, `_`, `!_`).Replace(strings.ToLower(ff.Query)) + "%"
		add(`(LOWER(f.resource) LIKE ? ESCAPE '!' OR LOWER(f.ident) LIKE ? ESCAPE '!' OR LOWER(f.package) LIKE ? ESCAPE '!')`, like, like, like)
	}
	if ff.New {
		add(`f.baseline = 0`)
	}
	if ff.Fixable {
		add(`f.fixed <> ''`)
	}
	if ff.OpenedIn > 0 {
		add(`f.opened_in = ? AND f.baseline = 0`, ff.OpenedIn)
	}
	if ff.GoneIn > 0 {
		add(`f.gone_in = ?`, ff.GoneIn)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const findingCols = `f.id, f.cluster, f.key, f.kind, f.severity, f.resource, f.ident, f.package, f.version, f.fixed, f.title,
  f.first_seen, f.last_seen, f.gone_at, f.baseline, f.ignored_at, f.ignored_by, ` + excepted

func scanFinding(sc interface{ Scan(...any) error }) (finding, error) {
	var (
		f                          finding
		first, last, gone, ignored sql.NullString
		baseline                   int
	)
	err := sc.Scan(&f.ID, &f.Cluster, &f.Key, &f.Kind, &f.Severity, &f.Resource, &f.Ident, &f.Package, &f.Version, &f.Fixed, &f.Title,
		&first, &last, &gone, &baseline, &ignored, &f.IgnoredBy, &f.Excepted)
	f.FirstSeen, f.LastSeen, f.GoneAt, f.IgnoredAt = dbkit.ParseTime(first), dbkit.ParseTime(last), dbkit.ParseTime(gone), dbkit.ParseTime(ignored)
	f.Baseline = baseline == 1
	return f, err
}

// worstFirst orders by severity, then newest. An unrated vulnerability is listed only for its
// high score, so it comes right after the high ones.
const worstFirst = ` ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'unknown' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
  f.first_seen DESC, f.resource, f.ident, f.id`

// findings is one page of findings, worst first then newest, and how many match.
func (s *store) findings(ctx context.Context, ff findingFilter, limit, offset int) ([]finding, int, error) {
	where, args := ff.where()
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM findings f`+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+findingCols+` FROM findings f`+where+worstFirst+` LIMIT ? OFFSET ?`), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

func (s *store) finding(ctx context.Context, id int64) (finding, error) {
	f, err := scanFinding(s.db.QueryRowContext(ctx, s.q(`SELECT `+findingCols+` FROM findings f WHERE f.id = ?`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return f, errNotFound
	}
	return f, err
}

// setIgnored marks a finding as fine (on) or open again (off).
func (s *store) setIgnored(ctx context.Context, id int64, on bool, by string, at time.Time) error {
	when, who := any(nil), ""
	if on {
		when, who = dbTime(at), by
	}
	return affected(s.db.ExecContext(ctx, s.q(`UPDATE findings SET ignored_at = ?, ignored_by = ? WHERE id = ?`), when, who, id))
}

// affected is errNotFound when a change touched no row.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errNotFound
	}
	return nil
}

// clusterCount is the open findings of one cluster.
type clusterCount struct {
	Open       int
	New        int // open and not baseline
	BySeverity map[string]int
	ByKind     map[string]map[string]int // by kind and severity
}

// querier is what counts reads through: the database, or a collection's transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// counts is the open findings of every cluster that has data, by name.
func (s *store) counts(ctx context.Context) (map[string]*clusterCount, error) {
	return s.countsOn(ctx, s.db)
}

func (s *store) countsOn(ctx context.Context, db querier) (map[string]*clusterCount, error) {
	rows, err := db.QueryContext(ctx, `SELECT f.cluster, f.kind, f.severity, f.baseline, COUNT(*) FROM findings f WHERE `+isOpen+` GROUP BY f.cluster, f.kind, f.severity, f.baseline`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*clusterCount{}
	for rows.Next() {
		var (
			name, kind, sev string
			baseline, n     int
		)
		if err := rows.Scan(&name, &kind, &sev, &baseline, &n); err != nil {
			return nil, err
		}
		c := out[name]
		if c == nil {
			c = &clusterCount{BySeverity: map[string]int{}, ByKind: map[string]map[string]int{}}
			out[name] = c
		}
		c.Open += n
		c.BySeverity[sev] += n
		if c.ByKind[kind] == nil {
			c.ByKind[kind] = map[string]int{}
		}
		c.ByKind[kind][sev] += n
		if baseline == 0 {
			c.New += n
		}
	}
	return out, rows.Err()
}

// exception is one row of exceptions.
type exception struct {
	ID        int64
	Cluster   string // "" = every cluster
	Kind      string // "" = every kind
	Resource  string // an image or resource, or everything under it when it ends in /
	Ident     string // a CVE, check, rule or control
	Key       string // one finding
	Reason    string
	CreatedBy string
	CreatedAt time.Time
}

func (s *store) exceptions(ctx context.Context) ([]exception, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, cluster, kind, resource, ident, finding_key, reason, created_by, created_at FROM exceptions ORDER BY cluster, resource, ident, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []exception{}
	for rows.Next() {
		var (
			e  exception
			at sql.NullString
		)
		if err := rows.Scan(&e.ID, &e.Cluster, &e.Kind, &e.Resource, &e.Ident, &e.Key, &e.Reason, &e.CreatedBy, &at); err != nil {
			return nil, err
		}
		e.CreatedAt = dbkit.ParseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// checkException trims an exception and names what is wrong with it ("" when fine): the form's
// field and code.
func checkException(e exception, clusters []clusterConfig) (exception, string, string) {
	for _, p := range []*string{&e.Cluster, &e.Kind, &e.Resource, &e.Ident, &e.Reason} {
		*p = strings.TrimSpace(*p)
	}
	bad := func(s string) bool { return len(s) > wire.MaxName || wire.Clean(s) != s }
	switch {
	case e.Cluster != "" && !hasCluster(clusters, e.Cluster):
		return e, "cluster", "unknown"
	case e.Kind != "" && !slices.Contains(wire.Kinds, e.Kind):
		return e, "kind", "unknown"
	case e.Resource == "" && e.Ident == "" && e.Key == "":
		return e, "resource", "empty" // an exception for everything would hide the whole cluster
	case bad(e.Resource) || bad(e.Ident):
		return e, "resource", "invalid"
	case e.Reason == "":
		return e, "reason", "empty"
	case wire.Clean(e.Reason) != e.Reason:
		return e, "reason", "too_long"
	}
	return e, "", ""
}

func (s *store) addException(ctx context.Context, e exception, at time.Time) (exception, error) {
	e.CreatedAt = at.UTC().Truncate(time.Second)
	err := s.db.QueryRowContext(ctx, s.q(`INSERT INTO exceptions (cluster, kind, resource, ident, finding_key, reason, created_by, created_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`), e.Cluster, e.Kind, e.Resource, e.Ident, e.Key, e.Reason, e.CreatedBy, dbTime(at)).Scan(&e.ID)
	return e, err
}

func (s *store) deleteException(ctx context.Context, id int64) error {
	return affected(s.db.ExecContext(ctx, s.q(`DELETE FROM exceptions WHERE id = ?`), id))
}
