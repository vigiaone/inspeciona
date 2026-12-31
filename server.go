package main

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/feedback"
	"gitlab.gutocarvalho.net/open/base/goweb/probe"
	"gitlab.gutocarvalho.net/open/base/goweb/release"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/relnotes"
)

type server struct {
	latest *release.Checker // the latest version of the app; nil with updates.check off (goweb 0022)
	probes *probe.Probes    // /livez, /readyz and the stop
	env    envConfig
	cfg    fileConfig                    // the file as the server started (restart-only settings)
	live   atomic.Pointer[live]          // what the file may change while running
	rl     *confkit.Reloader[fileConfig] // nil without a file
	tmpl   *template.Template
	st     *store
	auth   *auth.Auth
	tokens *auth.Tokens // the API's: `inspeciona token ...` and the /api-docs page
	now    func() time.Time
}

// apiTokens is the API's tokens (goweb decision 0008): a file in the data directory, or the
// database signInDB gives them.
func apiTokens(dataDir string, c fileConfig) *auth.Tokens {
	px, _ := auth.ParseProxies(strings.Join(c.TrustedProxies, ",")) // checked by parseConfig
	return &auth.Tokens{Path: filepath.Join(dataDir, "tokens.json"), Prefix: appName, TrustedProxies: px}
}

// newServer builds the server and its sign-in (goweb auth). ac comes from authConfig and
// tokens from apiTokens, both through signInDB.
func newServer(e envConfig, c fileConfig, ac auth.Config, tokens *auth.Tokens, st *store, tmpl *template.Template) (*server, error) {
	s := &server{env: e, cfg: c, tmpl: tmpl, st: st, tokens: tokens, now: time.Now}
	s.probes = probe.New()
	s.probes.Check("database", st.db.PingContext)
	if ac.DB != nil { // without it nobody is signed in
		s.probes.Check("sign-in database", ac.DB.SQL.PingContext)
	}
	s.apply(c)
	ac.Title, ac.Family, ac.Version = appName, c.Family, version
	ac.Lang = s.language
	ac.Feedback = func(lang string) feedback.View { return s.cfg.Feedback.View(appName, version, lang) }
	ac.OnError = func(w http.ResponseWriter, r *http.Request, status int, key string) {
		p := s.newPage(w, r)
		p.Status, p.AuthErr = status, key
		s.render(w, status, "error.html", p)
	}
	// sign-in events go to the log (stdout), one line each, never a secret
	ac.OnEvent = func(_ *http.Request, e auth.Event) {
		log.Printf("access: %s provider=%s account=%q level=%s detail=%q", e.Kind, e.Source, e.Account, e.Level, e.Detail)
	}
	var err error
	if s.auth, err = auth.New(ac); err != nil {
		return nil, err
	}
	// /admin/users revokes the tokens a local account made when it is disabled, demoted or
	// deleted, and a new account under an old name starts with none (goweb decision 0015)
	if l, ok := s.auth.Local(); ok {
		l.Tokens = s.tokens
	}
	return s, nil
}

// apply takes a new file: the live settings now, the rest logged as waiting for a restart.
func (s *server) apply(c fileConfig) {
	l := c.live()
	s.live.Store(&l)
	if wait := restartOnly(s.cfg, c); len(wait) > 0 {
		log.Printf("config: %s changed; it takes effect on restart", strings.Join(wait, ", "))
	}
}

func (s *server) settings() live { return *s.live.Load() }

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	s.probes.Register(mux)                      // /livez and /readyz
	mux.Handle("GET /healthz", s.probes.Live()) // docker's healthcheck and Uptime Kuma
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
	})
	assets, err := fs.Sub(assetFS, "assets")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(assets)))
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /release-notes", s.handleReleases)
	mux.Handle("GET /release-notes.json", relnotes.JSONHandler(appName, version, releases))

	// sign-in: /login, /auth/callback, /logout (+ /account and /admin/users for local accounts)
	s.auth.Register(mux)
	editor := func(h http.HandlerFunc) http.Handler { return s.auth.Require(auth.Editor, limitBody(s.auth.CSRF(h))) }
	viewer := func(h http.HandlerFunc) http.Handler { return s.auth.Require(auth.Viewer, h) }
	mux.Handle("GET /groups", viewer(s.handleGroups))
	mux.Handle("GET /problems", viewer(s.handleProblems))
	mux.Handle("GET /findings", viewer(s.handleFindings))
	mux.Handle("POST /findings/{id}/ignore", editor(s.handleIgnore))
	mux.Handle("POST /findings/{id}/reopen", editor(s.handleReopen))
	mux.Handle("POST /findings/{id}/except", editor(s.handleExceptFinding))
	mux.Handle("GET /images", viewer(s.handleImages))
	mux.Handle("GET /rebuild", viewer(s.handleRebuild))
	mux.Handle("GET /benchmarks", viewer(s.handleBenchmarks))
	mux.Handle("GET /collections", viewer(s.handleCollections))
	mux.Handle("GET /exceptions", viewer(s.handleExceptions))
	mux.Handle("POST /exceptions", editor(s.handleExceptionCreate))
	mux.Handle("POST /exceptions/{id}/delete", editor(s.handleExceptionDelete))

	// the API page (goweb apidocs, decision 0014): docs for everyone, a person's own tokens
	mux.HandleFunc("GET /api-docs", s.handleAPIDocs)
	mux.Handle("POST /api-docs", limitBody(s.auth.CSRF(http.HandlerFunc(s.handleAPIDocs))))
	apidocs.Register(mux)
	s.apiRoutes(mux)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusNotFound)
	})
	return recoverPanics(securityHeaders(mux))
}

// maxForm caps a form's body. The API's collection parts have their own limit (api.go).
const maxForm = 64 << 10

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		next.ServeHTTP(w, r)
	})
}

// securityHeaders go on every response. The CSP allows only the app's own files: no
// inline script or style, no third party. Loosen it per directive, with a comment
// saying why, when a page really needs more.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// recoverPanics turns a panic in one request into a 500 for that request only, and
// logs the stack. The visitor never sees the panic text.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.Error("panic", "method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// page is what every template gets.
type page struct {
	Lang     string
	Family   string // bolha | gcn: picks the accent and the "part of" link (VISUAL.md)
	T        map[string]string
	Version  string
	Release  release.View  // the version, the notice of a new one, where it runs
	Feedback feedback.View // where to report a problem
	Path     string
	Nav      string // which top link is current
	Releases template.HTML
	Status   int
	AuthErr  string // a sign-in error key from goweb (expired, denied, role...)
	TZ       *time.Location

	Account string        // signed-in name; empty when nobody is
	Local   bool          // a local account: link to /account
	Admin   bool          // a local administrator: link to /admin/users
	Editor  bool          // may change things
	CSRF    template.HTML // hidden field for the forms (sign-out included)

	APIPage *apidocs.Page // /api-docs
	Data    any           // the page's own data
}

func (s *server) newPage(w http.ResponseWriter, r *http.Request) page {
	lang := s.language(w, r)
	p := page{Lang: lang, Family: s.cfg.Family, T: translations[lang], Version: version, Release: s.latest.View(appName, version, lang, false), Feedback: s.cfg.Feedback.View(appName, version, lang), Path: r.URL.Path, TZ: s.cfg.location()}
	if u, ok := s.auth.User(r); ok {
		p.Release = s.latest.View(appName, version, lang, u.Level >= auth.Admin)
		p.Account, p.Local = u.Name, u.Provider == "local"
		p.Admin = p.Local && u.Level >= auth.Admin
		p.Editor = u.Level >= auth.Editor
		p.CSRF = s.auth.CSRFInput(w, r)
	}
	return p
}

func (s *server) handleReleases(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav, p.Releases = "releases", relnotes.HTML(releases)
	s.render(w, http.StatusOK, "releases.html", p)
}

// handleAPIDocs is the API page (goweb apidocs, decision 0014): the documentation for
// everyone and, signed in, the person's own read tokens (1, 7 or 30 days). Write scopes
// stay on the command line (inspeciona token add ... --scope findings:write).
func (s *server) handleAPIDocs(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "api"
	base := s.cfg.BaseURL
	o := apidocs.Options{App: appName, Kicker: "vigia · " + appName, BaseURL: base, Lang: p.Lang, Lede: p.T["api_lede"],
		Scopes: []apidocs.Def{{Name: "read", What: p.T["api_scope_read"]}, {Name: scopeFindings, What: p.T["api_scope_findings"]}, {Name: scopeCollect, What: p.T["api_scope_collect"]}},
		Examples: []apidocs.Example{
			{Title: p.T["api_ex_list"], Code: "TOKEN=" + appName + "_…   # " + p.T["api_from_vault"] + "\nAPI=" + base + "/api/v1\ncurl -s -H \"Authorization: Bearer $TOKEN\" \"$API/findings?severity=critical&fixable=1\""},
			{Title: p.T["api_ex_groups"], Code: "curl -s -H \"Authorization: Bearer $TOKEN\" \"$API/groups\""},
			{Title: p.T["api_ex_rebuild"], Code: "curl -s -H \"Authorization: Bearer $TOKEN\" \"$API/images?list=rebuild\""}}}
	ap, err := apidocs.New(w, r, s.auth, &auth.WebTokens{Tokens: s.tokens}, openapiDoc, o)
	if err != nil {
		s.fail(w, r, "api docs", err)
		return
	}
	p.APIPage = &ap
	s.render(w, http.StatusOK, "apidocs.html", p)
}

// fail logs an internal error and shows only the status.
func (s *server) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	log.Printf("%s %s: %s: %v", r.Method, r.URL.Path, what, err)
	s.renderError(w, r, http.StatusInternalServerError)
}

// renderError shows a translated error page. Never put an internal error's text
// (database, upstream API, file paths) on a page: log it and show the status.
func (s *server) renderError(w http.ResponseWriter, r *http.Request, status int) {
	p := s.newPage(w, r)
	p.Status = status
	s.render(w, status, "error.html", p)
}

// render executes into a buffer first, so a template error becomes a clean 500
// instead of half a page.
func (s *server) render(w http.ResponseWriter, status int, name string, data page) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(buf.Bytes()) // #nosec G104 -- the client went away; nothing to do
}

// funcs are the helpers the templates use.
var funcs = template.FuncMap{
	// sev is a severity's pill (style.css).
	"sev": func(s string) string {
		switch s {
		case "critical", "fail":
			return "danger"
		case "high", "unknown":
			return "warn"
		}
		return "info"
	},
	// when shows a time in the page's zone: dd/mm/yyyy hh:mm in pt, yyyy-mm-dd hh:mm in en.
	"when": func(t time.Time, tz *time.Location, lang string) string {
		if t.IsZero() {
			return "—"
		}
		if lang == "pt" {
			return t.In(tz).Format("02/01/2006 15:04")
		}
		return t.In(tz).Format("2006-01-02 15:04")
	},
}

// parseTemplates loads the pages and goweb's API page.
func parseTemplates() (*template.Template, error) {
	t, err := template.New("").Funcs(funcs).Funcs(apidocs.Funcs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return t.Parse(apidocs.Template)
}
