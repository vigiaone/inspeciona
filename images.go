package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
)

// image is one row of images: an image in use, with every vulnerability counted (the findings
// list only the worst ones).
type image struct {
	Cluster   string
	Repo      string
	Tag       string
	Digest    string
	OS        string
	Workloads []string
	Critical  int
	High      int
	Medium    int
	Low       int
	Unknown   int
	// OS packages with a version that fixes them: what rebuilding the image takes away
	OSCritical int
	OSHigh     int
	FirstSeen  time.Time
	LastSeen   time.Time
}

// The lists of images: the panel's page and the API's ?list=.
const (
	imagesAll     = "all"     // in use, most critical first
	imagesRebuild = "rebuild" // our own (own_images) that a rebuild would fix
)

var imageLists = []string{imagesAll, imagesRebuild}

// images is one page of a list and how many match. own are the prefixes of our own images.
func (s *store) images(ctx context.Context, list, cluster string, own []string, limit, offset int) ([]image, int, error) {
	cond, order, args := `gone_at IS NULL`, `critical DESC, high DESC, repo, tag`, []any{}
	switch list {
	case imagesAll:
	case imagesRebuild:
		if len(own) == 0 {
			return []image{}, 0, nil
		}
		var more string
		more, args = rebuildCond(own)
		cond += ` AND ` + more
		order = `os_critical DESC, os_high DESC, repo, tag`
	default:
		return nil, 0, fmt.Errorf("no image list %q", list)
	}
	if cluster != "" {
		cond, args = cond+` AND cluster = ?`, append(args, cluster)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM images WHERE `+cond), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT cluster, repo, tag, digest, os, workloads, critical, high, medium, low, unknown, os_critical, os_high, first_seen, last_seen
  FROM images WHERE `+cond+` ORDER BY `+order+` LIMIT ? OFFSET ?`), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []image{}
	for rows.Next() {
		var (
			m           image
			where       string
			first, last sql.NullString
		)
		if err := rows.Scan(&m.Cluster, &m.Repo, &m.Tag, &m.Digest, &m.OS, &where, &m.Critical, &m.High, &m.Medium, &m.Low, &m.Unknown,
			&m.OSCritical, &m.OSHigh, &first, &last); err != nil {
			return nil, 0, err
		}
		m.Workloads = lines(where)
		m.FirstSeen, m.LastSeen = dbkit.ParseTime(first), dbkit.ParseTime(last)
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// rebuildCond picks our own images (own, not empty) that a rebuild would fix.
func rebuildCond(own []string) (string, []any) {
	var (
		ors  []string
		args []any
	)
	for _, p := range own {
		ors, args = append(ors, `substr(repo, 1, length(?)) = ?`), append(args, p, p)
	}
	return `os_critical + os_high > 0 AND (` + strings.Join(ors, " OR ") + `)`, args
}

// benchmark is one row of benchmarks: a compliance report (Node empty) or a node's CIS run.
type benchmark struct {
	Cluster string
	Name    string
	Node    string
	Pass    int
	Fail    int
	Warn    int
	RunAt   time.Time
}

// benchmarks: the compliance reports first, then the nodes.
func (s *store) benchmarks(ctx context.Context, cluster string) ([]benchmark, error) {
	where, args := "", []any{}
	if cluster != "" {
		where, args = ` WHERE cluster = ?`, append(args, cluster)
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT cluster, name, node, pass, fail, warn, run_at FROM benchmarks`+where+` ORDER BY cluster, node, name`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []benchmark{}
	for rows.Next() {
		var (
			b  benchmark
			at sql.NullString
		)
		if err := rows.Scan(&b.Cluster, &b.Name, &b.Node, &b.Pass, &b.Fail, &b.Warn, &at); err != nil {
			return nil, err
		}
		b.RunAt = dbkit.ParseTime(at)
		out = append(out, b)
	}
	return out, rows.Err()
}
