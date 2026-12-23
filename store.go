package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/base/goweb/pgkit"
	"gitlab.gutocarvalho.net/open/base/goweb/sqlitekit"
)

// The data lives in PostgreSQL or in one SQLite file (goweb decision 0010): INSPECIONA_DB is a
// postgres:// DSN or a file path. The SQL is written once with "?" placeholders, rebound for
// PostgreSQL (dbkit.Rebind). Times are UTC text (dbkit.TimeLayout) on both, TIMESTAMPTZ columns
// on PostgreSQL, read back with dbkit.ParseTime. Flags are 0/1 integers on both.
//
// What is kept, per cluster (its name in the file):
//   - collections: one row per collection received, with its counts: the history;
//   - parts: the bodies of a collection until the worker processes it, then deleted;
//   - sources: since when each kind of report has been read in full;
//   - findings: everything ever found (docs/decisions/0006), deleted only by upkeep, long after
//     they are gone;
//   - images, benchmarks: the last view of each image in use and of each benchmark;
//   - cluster_locks: one row per cluster, held while its collections are begun or processed;
//   - exceptions: what is expected and not worth a look.

// sqliteSchema is the app's tables on SQLite. A column added later goes in a
// sqlitekit.AddColumns list; never edit a released statement.
var sqliteSchema = []string{
	`CREATE TABLE IF NOT EXISTS collections (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		cluster       TEXT NOT NULL,
		state         TEXT NOT NULL,
		started_at    TEXT NOT NULL,
		received_at   TEXT NOT NULL,
		finished_at   TEXT,
		created_by    TEXT NOT NULL,
		collector     TEXT NOT NULL DEFAULT '',
		seed          INTEGER NOT NULL DEFAULT 0,
		parts         INTEGER NOT NULL DEFAULT 0,
		sources       TEXT NOT NULL DEFAULT '{}',
		new_findings  INTEGER NOT NULL DEFAULT 0,
		gone          INTEGER NOT NULL DEFAULT 0,
		open_findings INTEGER NOT NULL DEFAULT 0,
		critical      INTEGER NOT NULL DEFAULT 0,
		high          INTEGER NOT NULL DEFAULT 0,
		images        INTEGER NOT NULL DEFAULT 0,
		listing       TEXT NOT NULL DEFAULT '',
		counts        TEXT NOT NULL DEFAULT '{}',
		unscanned     TEXT NOT NULL DEFAULT '',
		error         TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS collections_cluster ON collections (cluster, id)`,
	`CREATE TABLE IF NOT EXISTS parts (
		collection_id INTEGER NOT NULL,
		part          INTEGER NOT NULL,
		size          INTEGER NOT NULL,
		body          TEXT NOT NULL,
		PRIMARY KEY (collection_id, part)
	)`,
	`CREATE TABLE IF NOT EXISTS sources (
		cluster  TEXT NOT NULL,
		kind     TEXT NOT NULL,
		first_ok TEXT NOT NULL,
		last_ok  TEXT NOT NULL,
		PRIMARY KEY (cluster, kind)
	)`,
	`CREATE TABLE IF NOT EXISTS findings (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		cluster     TEXT NOT NULL,
		key         TEXT NOT NULL,
		kind        TEXT NOT NULL,
		severity    TEXT NOT NULL,
		resource    TEXT NOT NULL,
		ident       TEXT NOT NULL,
		package     TEXT NOT NULL DEFAULT '',
		version     TEXT NOT NULL DEFAULT '',
		fixed       TEXT NOT NULL DEFAULT '',
		os_package  INTEGER NOT NULL DEFAULT 0,
		title       TEXT NOT NULL DEFAULT '',
		first_seen  TEXT NOT NULL,
		last_seen   TEXT NOT NULL,
		opened_in   INTEGER NOT NULL,
		gone_at     TEXT,
		gone_in     INTEGER NOT NULL DEFAULT 0,
		baseline    INTEGER NOT NULL DEFAULT 0,
		ignored_at  TEXT,
		ignored_by  TEXT NOT NULL DEFAULT '',
		UNIQUE (cluster, key)
	)`,
	`CREATE INDEX IF NOT EXISTS findings_resource ON findings (cluster, kind, resource)`,
	`CREATE TABLE IF NOT EXISTS images (
		cluster    TEXT NOT NULL,
		repo       TEXT NOT NULL,
		tag        TEXT NOT NULL,
		digest     TEXT NOT NULL DEFAULT '',
		os         TEXT NOT NULL DEFAULT '',
		workloads  TEXT NOT NULL DEFAULT '',
		critical   INTEGER NOT NULL DEFAULT 0,
		high       INTEGER NOT NULL DEFAULT 0,
		medium     INTEGER NOT NULL DEFAULT 0,
		low        INTEGER NOT NULL DEFAULT 0,
		unknown    INTEGER NOT NULL DEFAULT 0,
		os_critical INTEGER NOT NULL DEFAULT 0,
		os_high    INTEGER NOT NULL DEFAULT 0,
		first_seen TEXT NOT NULL,
		last_seen  TEXT NOT NULL,
		gone_at    TEXT,
		PRIMARY KEY (cluster, repo, tag)
	)`,
	`CREATE TABLE IF NOT EXISTS benchmarks (
		cluster   TEXT NOT NULL,
		name      TEXT NOT NULL,
		node      TEXT NOT NULL,
		pass      INTEGER NOT NULL,
		fail      INTEGER NOT NULL,
		warn      INTEGER NOT NULL,
		run_at    TEXT,
		last_seen TEXT NOT NULL,
		PRIMARY KEY (cluster, name, node)
	)`,
	`CREATE TABLE IF NOT EXISTS exceptions (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		cluster     TEXT NOT NULL DEFAULT '',
		kind        TEXT NOT NULL DEFAULT '',
		resource    TEXT NOT NULL DEFAULT '',
		ident       TEXT NOT NULL DEFAULT '',
		finding_key TEXT NOT NULL DEFAULT '',
		reason      TEXT NOT NULL,
		created_by  TEXT NOT NULL,
		created_at  TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS upkeep (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		at      TEXT NOT NULL,
		removed INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS cluster_locks (
		cluster TEXT PRIMARY KEY,
		n       INTEGER NOT NULL
	)`,
}

// sqliteColumns were added after the first release (app-2 on PostgreSQL).
var sqliteColumns = map[string][]sqlitekit.Column{
	"parts":    {{Name: "item_rows", Add: `ALTER TABLE parts ADD COLUMN item_rows INTEGER NOT NULL DEFAULT 0`}},
	"findings": {{Name: "silent_since", Add: `ALTER TABLE findings ADD COLUMN silent_since TEXT`}},
	"images":   {{Name: "silent_since", Add: `ALTER TABLE images ADD COLUMN silent_since TEXT`}},
}

// pgMigrations is the same on PostgreSQL. Released migrations are never edited or reordered:
// a change is a new step ("app-2") appended here.
var pgMigrations = []pgkit.Migration{{Name: "app-1", SQL: `
CREATE TABLE collections (
  id            BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  cluster       TEXT NOT NULL,
  state         TEXT NOT NULL,
  started_at    TIMESTAMPTZ NOT NULL,
  received_at   TIMESTAMPTZ NOT NULL,
  finished_at   TIMESTAMPTZ,
  created_by    TEXT NOT NULL,
  collector     TEXT NOT NULL DEFAULT '',
  seed          INTEGER NOT NULL DEFAULT 0,
  parts         INTEGER NOT NULL DEFAULT 0,
  sources       TEXT NOT NULL DEFAULT '{}',
  new_findings  INTEGER NOT NULL DEFAULT 0,
  gone          INTEGER NOT NULL DEFAULT 0,
  open_findings INTEGER NOT NULL DEFAULT 0,
  critical      INTEGER NOT NULL DEFAULT 0,
  high          INTEGER NOT NULL DEFAULT 0,
  images        INTEGER NOT NULL DEFAULT 0,
  listing       TEXT NOT NULL DEFAULT '',
  counts        TEXT NOT NULL DEFAULT '{}',
  unscanned     TEXT NOT NULL DEFAULT '',
  error         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX collections_cluster ON collections (cluster, id);
CREATE TABLE parts (
  collection_id BIGINT NOT NULL,
  part          INTEGER NOT NULL,
  size          INTEGER NOT NULL,
  body          TEXT NOT NULL,
  PRIMARY KEY (collection_id, part)
);
CREATE TABLE sources (
  cluster  TEXT NOT NULL,
  kind     TEXT NOT NULL,
  first_ok TIMESTAMPTZ NOT NULL,
  last_ok  TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (cluster, kind)
);
CREATE TABLE findings (
  id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  cluster     TEXT NOT NULL,
  key         TEXT NOT NULL,
  kind        TEXT NOT NULL,
  severity    TEXT NOT NULL,
  resource    TEXT NOT NULL,
  ident       TEXT NOT NULL,
  package     TEXT NOT NULL DEFAULT '',
  version     TEXT NOT NULL DEFAULT '',
  fixed       TEXT NOT NULL DEFAULT '',
  os_package  INTEGER NOT NULL DEFAULT 0,
  title       TEXT NOT NULL DEFAULT '',
  first_seen  TIMESTAMPTZ NOT NULL,
  last_seen   TIMESTAMPTZ NOT NULL,
  opened_in   BIGINT NOT NULL,
  gone_at     TIMESTAMPTZ,
  gone_in     BIGINT NOT NULL DEFAULT 0,
  baseline    INTEGER NOT NULL DEFAULT 0,
  ignored_at  TIMESTAMPTZ,
  ignored_by  TEXT NOT NULL DEFAULT '',
  UNIQUE (cluster, key)
);
CREATE INDEX findings_resource ON findings (cluster, kind, resource);
CREATE TABLE images (
  cluster    TEXT NOT NULL,
  repo       TEXT NOT NULL,
  tag        TEXT NOT NULL,
  digest     TEXT NOT NULL DEFAULT '',
  os         TEXT NOT NULL DEFAULT '',
  workloads  TEXT NOT NULL DEFAULT '',
  critical   INTEGER NOT NULL DEFAULT 0,
  high       INTEGER NOT NULL DEFAULT 0,
  medium     INTEGER NOT NULL DEFAULT 0,
  low        INTEGER NOT NULL DEFAULT 0,
  unknown    INTEGER NOT NULL DEFAULT 0,
  os_critical INTEGER NOT NULL DEFAULT 0,
  os_high    INTEGER NOT NULL DEFAULT 0,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen  TIMESTAMPTZ NOT NULL,
  gone_at    TIMESTAMPTZ,
  PRIMARY KEY (cluster, repo, tag)
);
CREATE TABLE benchmarks (
  cluster   TEXT NOT NULL,
  name      TEXT NOT NULL,
  node      TEXT NOT NULL,
  pass      INTEGER NOT NULL,
  fail      INTEGER NOT NULL,
  warn      INTEGER NOT NULL,
  run_at    TIMESTAMPTZ,
  last_seen TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (cluster, name, node)
);
CREATE TABLE exceptions (
  id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  cluster     TEXT NOT NULL DEFAULT '',
  kind        TEXT NOT NULL DEFAULT '',
  resource    TEXT NOT NULL DEFAULT '',
  ident       TEXT NOT NULL DEFAULT '',
  finding_key TEXT NOT NULL DEFAULT '',
  reason      TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL
);
CREATE TABLE upkeep (
  id      BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  at      TIMESTAMPTZ NOT NULL,
  removed INTEGER NOT NULL
);
`}, {Name: "app-2", SQL: `
CREATE TABLE cluster_locks (
  cluster TEXT PRIMARY KEY,
  n       BIGINT NOT NULL
);
ALTER TABLE parts ADD COLUMN item_rows INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN silent_since TIMESTAMPTZ;
ALTER TABLE images ADD COLUMN silent_since TIMESTAMPTZ;
`}}

// optionalSQLite and optionalPG are the tables of optional parts (report.go adds its queue).
var (
	optionalSQLite []string
	optionalPG     []pgkit.Migration
)

func isDSN(target string) bool {
	return strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://")
}

type store struct {
	db   *sql.DB
	jobs *jobs.Store // the worker's schedule and queue (goweb jobs)
	// set by an optional part (report.go) when reporting is on, nil otherwise: queueCluster
	// queues a cluster's summary after its collection, in the collection's transaction
	queueCluster func(ctx context.Context, tx *sql.Tx, c collection) error
}

// openStore opens the database and brings its tables up to date: the app's, then goweb's
// (jobs; confkit's last good config file), then the optional parts'. Only appended to.
func openStore(target string) (*store, error) {
	var (
		db  *sql.DB
		err error
	)
	if isDSN(target) {
		m := slices.Concat(pgMigrations, jobs.PostgresMigrations, confkit.PostgresMigrations, optionalPG)
		db, err = pgkit.Open(target, pgkit.Options{}, m...)
	} else {
		db, err = sqlitekit.Open(target, false, slices.Concat(sqliteSchema, []string{jobs.Schema, confkit.Schema}, optionalSQLite)...)
	}
	if err != nil {
		return nil, err
	}
	if !isDSN(target) {
		for table, cols := range sqliteColumns {
			err := sqlitekit.AddColumns(db, table, cols)
			if err != nil { // the panel and the worker start together: the other one added it
				err = sqlitekit.AddColumns(db, table, cols)
			}
			if err != nil {
				return nil, errors.Join(err, db.Close())
			}
		}
	}
	return &store{db: db, jobs: &jobs.Store{DB: db}}, nil
}

func (s *store) Close() error { return s.db.Close() }

func (s *store) q(query string) string { return dbkit.Rebind(s.db, query) }

func dbTime(t time.Time) string { return t.UTC().Format(dbkit.TimeLayout) }

// nullTime is a time for a column that may be NULL: the zero time is NULL.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return dbTime(t)
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

var errNotFound = errors.New("not found")
