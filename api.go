package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// The API (/api/v1) follows goweb's API standard (docs/api-standard.md there, decisions 0008
// and 0009): reads with a token or a signed-in session, writes only with a Bearer token holding
// the route's scope (never a session: the API has no CSRF). openapi.yaml is the contract: served
// at /api/v1/openapi.json, shown on /api-docs, and held against the routes by api_test.go.
// Change both together.

//go:embed openapi.yaml
var openapiDoc []byte

const (
	scopeFindings = "findings:write"    // ignore a finding, or open it again
	scopeCollect  = "collections:write" // send a collection: the collector's token holds only this
	maxAPIBody    = 64 << 10            // but a part: wire.MaxPartBytes
)

// apiRoutes registers the API and returns its router (the tests hold its routes against
// openapi.yaml).
func (s *server) apiRoutes(mux *http.ServeMux) *api.Router {
	read := func(h http.Handler) http.Handler { return s.auth.RequireToken(s.tokens, auth.Viewer, h) }
	write := func(scope string, h http.HandlerFunc) http.Handler { return s.auth.RequireScope(s.tokens, scope, h) }
	r := api.NewRouter(mux, read) // unknown /api/v1 paths: JSON 404, still behind the guard
	r.Handle("GET /health", read(http.HandlerFunc(s.apiHealth)))
	r.Handle("GET /summary", read(http.HandlerFunc(s.apiSummary)))
	r.Handle("GET /groups", read(http.HandlerFunc(s.apiGroups)))
	r.Handle("GET /problems", read(http.HandlerFunc(s.apiProblems)))
	r.Handle("GET /findings", read(http.HandlerFunc(s.apiFindings)))
	r.Handle("GET /images", read(http.HandlerFunc(s.apiImages)))
	r.Handle("GET /benchmarks", read(http.HandlerFunc(s.apiBenchmarks)))
	r.Handle("GET /collections", read(http.HandlerFunc(s.apiCollections)))
	r.Handle("GET /exceptions", read(http.HandlerFunc(s.apiExceptions)))
	r.Handle("POST /findings/{id}/ignore", write(scopeFindings, s.apiIgnore))
	r.Handle("DELETE /findings/{id}/ignore", write(scopeFindings, s.apiReopen))
	r.Handle("POST /collections", write(scopeCollect, s.apiBegin))
	r.Handle("POST /collections/{id}/items", write(scopeCollect, s.apiItems))
	r.Handle("POST /collections/{id}/finish", write(scopeCollect, s.apiFinish))
	if err := r.ServeSpec(openapiDoc); err != nil {
		panic(err) // the embedded document is checked by the tests
	}
	return r
}

func (s *server) apiFail(w http.ResponseWriter, what string, err error) {
	log.Printf("api %s: %v", what, err)
	api.Error(w, http.StatusInternalServerError, api.CodeInternal, "internal error, logged")
}

// GET /api/v1/health: the database, the worker's pulse and the config file.
func (s *server) apiHealth(w http.ResponseWriter, r *http.Request) {
	api.WriteHealth(w, s.health(r.Context()))
}

// newMetrics is what /metrics shows (goweb metrics): the requests and the health's checks.
func (s *server) newMetrics() *metrics.Registry {
	m := metrics.New(appName, version)
	m.Health(s.health)
	return m
}

// health is the answer of /api/v1/health, read by /metrics too.
func (s *server) health(ctx context.Context) api.Health {
	h := api.Health{App: appName, Version: version, Checks: map[string]api.Check{}}
	now := s.now()
	if err := s.st.db.PingContext(ctx); err != nil {
		log.Printf("health: database: %v", err)
		h.Checks["database"] = api.Check{Status: api.StatusDown, Detail: "unreachable"}
	} else {
		h.Checks["database"] = api.Check{Status: api.StatusOK, At: api.Time(now)}
	}
	seen, err := s.st.jobs.WorkerLastSeen()
	switch {
	case err != nil:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "unknown"}
	case seen.IsZero():
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "has not run yet"}
	case now.Sub(seen) > 3*workerTick:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "late", At: api.Time(seen)}
	default:
		h.Checks["worker"] = api.Check{Status: api.StatusOK, At: api.Time(seen)}
	}
	h.Checks["collections"] = s.collectionsCheck(ctx, now)
	if s.rl != nil {
		_, st := s.rl.Current()
		c := api.Check{Status: api.StatusOK, At: api.Time(st.LoadedAt)}
		if st.Err != nil || st.FromLastGood {
			c = api.Check{Status: api.StatusDegraded, Detail: "the file was refused; the last good one is in use", At: api.Time(st.LoadedAt)}
		}
		h.Checks["config"] = c
	}
	return h
}

// collectionsCheck is degraded when a cluster of the file has sent nothing for stale_hours, or
// its last collection was partial. A cluster added minutes ago is late until its first one.
func (s *server) collectionsCheck(ctx context.Context, now time.Time) api.Check {
	last, err := s.st.lastCollections(ctx)
	if err != nil {
		return api.Check{Status: api.StatusDegraded, Detail: "unknown"}
	}
	c := api.Check{Status: api.StatusOK}
	set := s.settings()
	var oldest time.Time
	for _, cl := range set.clusters {
		l := last[cl.Name]
		if oldest.IsZero() || l.Finished.Before(oldest) {
			oldest = l.Finished
		}
		switch {
		case now.Sub(l.Finished) > set.stale:
			return api.Check{Status: api.StatusDegraded, Detail: cl.Name + ": no recent collection", At: api.Time(l.Finished)}
		case l.State == colPartial:
			c = api.Check{Status: api.StatusDegraded, Detail: cl.Name + ": not read in full: " + strings.Join(l.Missing(), ", ")}
		}
	}
	c.At = api.Time(oldest)
	return c
}

// who names the token that wrote, for created_by.
func who(r *http.Request) string {
	if t, ok := auth.TokenFrom(r); ok {
		return "token:" + t.Name
	}
	return "token"
}

// A megabyte of "{},{}," becomes a hundred in memory: what a body lists is counted before it is
// decoded, and only a few are decoded at a time.
const maxCommas = 60_000 // 5000 rows with every field are 40,000

var decoding = make(chan struct{}, 4)

// commas counts them outside strings: every element and field but the first has one before it.
func commas(b []byte) (n int) {
	quoted := false
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				n++
			}
		}
	}
	return n
}

// decodeBody reads one JSON object with known fields only; it answers and says false otherwise.
func decodeBody(w http.ResponseWriter, r *http.Request, max int64, into any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err == nil && commas(body) > maxCommas {
		api.Error(w, http.StatusRequestEntityTooLarge, "too_large", "the body lists too much")
		return false
	}
	if err == nil {
		decoding <- struct{}{}
		defer func() { <-decoding }()
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err = dec.Decode(into); err == nil && dec.Decode(&struct{}{}) == io.EOF {
			return true
		}
	}
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		api.Error(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("the body is limited to %d bytes", max))
		return false
	}
	api.Error(w, http.StatusBadRequest, api.CodeBadJSON, "one JSON object, as the OpenAPI document describes it")
	return false
}

func invalid(w http.ResponseWriter, message, field, code string) {
	api.Fail(w, http.StatusUnprocessableEntity, api.Problem{Error: api.CodeInvalid, Message: message, Fields: []api.FieldError{{Field: field, Code: code}}})
}

// pathID is the {id} of a route; it answers and says false when it is not a positive number.
func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, "id is a positive number")
		return 0, false
	}
	return id, true
}

// The collection's three steps. The WAF in front does not read the parts' bodies (0005): the
// scope was checked before any of this runs, and nothing is stored that Check did not pass.

// POST /api/v1/collections
func (s *server) apiBegin(w http.ResponseWriter, r *http.Request) {
	var b wire.Begin
	if !decodeBody(w, r, maxAPIBody, &b) {
		return
	}
	now := s.now()
	if t, ok := auth.TokenFrom(r); !ok || !s.tokens.Has(t, clusterScope(b.Cluster)) {
		api.Error(w, http.StatusForbidden, api.CodeForbidden, "the token does not hold cluster:<name> for this cluster")
		return
	}
	if field, code := checkBegin(b, s.settings().clusters, now); field != "" {
		invalid(w, "the collection was refused", field, code)
		return
	}
	c, err := s.st.beginCollection(r.Context(), b, who(r), now)
	if errors.Is(err, errBusy) {
		api.Error(w, http.StatusConflict, "busy", "earlier collections of this cluster still wait for the worker, or too many were begun today")
		return
	} else if err != nil {
		s.apiFail(w, "begin collection", err)
		return
	}
	api.JSON(w, http.StatusCreated, deliveryOf(c))
}

// delivery is all the collector is told: its token does not read what the panel knows.
type delivery struct {
	Version    string `json:"version"`
	Collection struct {
		ID      int64  `json:"id"`
		Cluster string `json:"cluster"`
		State   string `json:"state"`
	} `json:"collection"`
}

func deliveryOf(c collection) delivery {
	d := delivery{Version: version}
	d.Collection.ID, d.Collection.Cluster, d.Collection.State = c.ID, c.Cluster, c.State
	return d
}

// ownCollection is the {id} of the route when the token may deliver for its cluster. Another
// cluster's is answered like one that does not exist. It runs before the body is read.
func (s *server) ownCollection(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return 0, false
	}
	c, err := s.st.collection(r.Context(), id)
	if err != nil && !errors.Is(err, errNotFound) {
		s.apiFail(w, "collection", err)
		return 0, false
	}
	if t, ok := auth.TokenFrom(r); err != nil || !ok || !s.tokens.Has(t, clusterScope(c.Cluster)) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such collection")
		return 0, false
	}
	return id, true
}

// POST /api/v1/collections/{id}/items?part=N
func (s *server) apiItems(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ownCollection(w, r)
	if !ok {
		return
	}
	part, err := strconv.Atoi(r.URL.Query().Get("part"))
	if err != nil || part < 1 || part > wire.MaxParts {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, fmt.Sprintf("part is 1 to %d", wire.MaxParts))
		return
	}
	var p wire.Part
	if !decodeBody(w, r, wire.MaxPartBytes, &p) {
		return
	}
	if err := p.Check(); err != nil {
		api.Error(w, http.StatusUnprocessableEntity, api.CodeInvalid, err.Error())
		return
	}
	body, err := json.Marshal(p) // what was checked, not what was sent
	if err != nil {
		s.apiFail(w, "part", err)
		return
	}
	if err := s.st.addPart(r.Context(), id, part, body, p.Rows()); errors.Is(err, errState) {
		api.Error(w, http.StatusConflict, "not_open", "the collection is not open")
		return
	} else if errors.Is(err, errTooBig) {
		api.Error(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("a collection is limited to %d bytes and %d rows", maxCollection, maxRows))
		return
	} else if err != nil {
		s.apiFail(w, "part", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		Part    int    `json:"part"`
		Items   int    `json:"items"`
	}{version, part, len(p.Items)})
}

// POST /api/v1/collections/{id}/finish
func (s *server) apiFinish(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ownCollection(w, r)
	if !ok {
		return
	}
	var f wire.Finish
	if !decodeBody(w, r, maxAPIBody, &f) {
		return
	}
	if err := f.Check(); err != nil {
		api.Error(w, http.StatusUnprocessableEntity, api.CodeInvalid, err.Error())
		return
	}
	err := s.st.finishCollection(r.Context(), id, f, s.now())
	switch {
	case errors.Is(err, errNotFound):
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such collection")
	case errors.Is(err, errState):
		api.Error(w, http.StatusConflict, "not_open", "the collection was given up; begin another")
	case errors.Is(err, errParts):
		api.Error(w, http.StatusConflict, "parts_missing", "not every part from 1 to parts was received")
	case err != nil:
		s.apiFail(w, "finish collection", err)
	default:
		c, err := s.st.collection(r.Context(), id)
		if err != nil {
			s.apiFail(w, "finish collection", err)
			return
		}
		api.JSON(w, http.StatusAccepted, deliveryOf(c))
	}
}
