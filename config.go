package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/auth/authdb"
	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/feedback"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/base/goweb/release"
)

// Configuration is the file (goweb decision 0011, this repo's docs/decisions/0002 and 0003): the
// app's settings, its sign-in providers and its optional parts live in one file, inspeciona.yaml,
// which the pipeline deploys and the app reads again while it runs. The environment holds only
// the secrets and what the process needs before it can read the file (bootstrapEnv). A variable
// that used to hold a setting refuses the start (retiredEnv): the file is the only place.

const (
	appName   = "inspeciona" // cookies, token prefix, the API document's app name
	envPrefix = "INSPECIONA" // every variable starts with it

	defaultFamily = "gcn" // new.sh sets gcn for open/gcn/... and open/vigia/... projects
	configEvery   = time.Minute
)

// Optional parts plug in from their own file's init (report.go does), so removing a part is
// deleting its file and its keys' line in fileConfig; nothing else calls it.
var (
	configChecks []func(fileConfig) error                                    // more checks in parseConfig
	restartKeys  []func(now, next fileConfig) []string                       // more restart-only settings
	panelChecks  []func(fileConfig) error                                    // may refuse to start the panel
	workerStarts []func(ctx context.Context, w *worker, listen string) error // when the worker starts
)

// envConfig is what comes from the environment (see panel.env.example and worker.env.example).
type envConfig struct {
	listen  string // INSPECIONA_LISTEN: host:port or :port; the healthcheck follows it
	dataDir string // INSPECIONA_DATA_DIR: accounts, tokens, revoked sessions, the SQLite file
	db      string // INSPECIONA_DB: a postgres:// DSN or a SQLite file (default <data dir>/inspeciona.db)
	authDB  string // INSPECIONA_AUTH_DB: accounts, tokens and ended sessions in a database instead of the data dir (several replicas)
	config  string // INSPECIONA_CONFIG: the YAML file; empty = the defaults below, no sign-in config
}

func getenv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(envPrefix + "_" + key)); v != "" {
		return v
	}
	return fallback
}

// bootstrapEnv are the variables read before the file: everything else in the environment is a
// secret (secretEnv, or a variable the file names in a *_env key).
var bootstrapEnv = []string{"LISTEN", "DATA_DIR", "DB", "AUTH_DB", "CONFIG"}

// secretEnv are the fixed secrets: SECRET signs the sign-in cookies, AUTH_KEY seals TOTP secrets.
var secretEnv = []string{"SECRET", "AUTH_KEY"}

// retiredEnv are the variables that held a setting (inspeciona 0.x, and the ones goweb's auth.FromEnv
// reads), each with the file key that holds it now. One set in the environment stops the start
// with both names, never the value (TestRetiredEnvRefused). The secrets a provider needs are not
// here: they are named by the provider's client_id_env and client_secret_env.
var retiredEnv = []struct{ name, key string }{
	{"LANG", "lang"},
	{"FAMILY", "family"},
	{"BASE_URL", "base_url"},
	{"TRUSTED_PROXIES", "trusted_proxies"},
	{"AUTH", "auth.providers"},
	{"AUTH_CONFIG", "auth"},
	{"SESSION_TTL", "auth.session_ttl"},
	{"GLOBAL_ADMINS", "auth.global_admins"},
	{"ROLES", "auth.providers[].roles"},
	{"INSTANCE", "auth.providers[].instance"},
	{"OIDC_ISSUER", "auth.providers[].issuer"},
	{"OIDC_SCOPES", "auth.providers[].scopes"},
	{"OIDC_ROLES_CLAIM", "auth.providers[].roles_claim"},
	{"OIDC_ORG_ROLES_CLAIM", "auth.providers[].org_roles_claim"},
	{"OIDC_ROLES_ORG", "auth.providers[].roles_org"},
	{"OIDC_END_SESSION", "auth.providers[].end_session"},
	{"OIDC_PROMPT", "auth.providers[].prompt"},
	{"TOTP_LEVEL", "auth.providers[].totp_level"},
	{"USERS_FILE", "auth.providers[].users_file"},
	{"SESSIONS_FILE", "no key: the revoked sessions live in " + envPrefix + "_DATA_DIR or _AUTH_DB"},
}

// refuseRetiredEnv names the first former setting variable that is set, and its file key.
func refuseRetiredEnv(getenv func(string) string) error {
	for _, r := range retiredEnv {
		if strings.TrimSpace(getenv(envPrefix+"_"+r.name)) != "" {
			return fmt.Errorf("%s_%s is set, but settings come only from the config file: move it to %s in %s_CONFIG and remove the variable", envPrefix, r.name, r.key, envPrefix)
		}
	}
	return nil
}

func loadEnv() (envConfig, error) {
	if err := refuseRetiredEnv(os.Getenv); err != nil {
		return envConfig{}, err
	}
	e := envConfig{listen: getenv("LISTEN", ":8080"), dataDir: getenv("DATA_DIR", "data"), config: getenv("CONFIG", ""), authDB: getenv("AUTH_DB", "")}
	e.db = getenv("DB", filepath.Join(e.dataDir, appName+".db"))
	if _, _, err := net.SplitHostPort(e.listen); err != nil {
		return e, fmt.Errorf("%s_LISTEN must be host:port or :port, got %q", envPrefix, e.listen)
	}
	return e, nil
}

// fileConfig is inspeciona.yaml (config.example.yaml has every key, commented). Unknown keys are
// refused; a secret is never in the file, only the name of the variable holding it (*_env).
type fileConfig struct {
	BaseURL        string   `yaml:"base_url"`        // the public https address (sign-in callback, API docs)
	Lang           string   `yaml:"lang"`            // pt | en: when the browser asks for neither (live)
	Family         string   `yaml:"family"`          // bolha (yellow) | gcn (red), VISUAL.md
	TimeZone       string   `yaml:"timezone"`        // dates on the pages and the worker's default schedule
	TrustedProxies []string `yaml:"trusted_proxies"` // whose X-Forwarded-For the rate limits believe
	// Clusters the panel takes collections from (live)
	Clusters []clusterConfig `yaml:"clusters"`
	// OwnImages are the prefixes of the images we build: what "to rebuild" lists (live)
	OwnImages []string `yaml:"own_images"`
	// RetentionDays keeps what is over (gone findings, old collections) this long (the worker's)
	RetentionDays int `yaml:"retention_days"`
	// StaleHours without a collection of a cluster degrade the health (live)
	StaleHours int `yaml:"stale_hours"`
	// Collect is only for `inspeciona collect`, inside the cluster (clusters.go)
	Collect collectConfig `yaml:"collect"`
	// Metrics: the /metrics listener, opened by the panel only (goweb metrics, its decision 0018)
	Metrics metrics.Config `yaml:"metrics"`
	// Feedback: the links to report a problem or ask for a feature (goweb feedback, its decision 0029)
	Feedback feedback.Config `yaml:"feedback"`
	// Updates: the daily lookup of new versions, by the panel only (goweb release, its decision 0022)
	Updates release.Config `yaml:"updates"`
	// reportKeys (report.go): vigia_central, panel, instance. Remove this line with report.go.
	reportKeys `yaml:",inline"`
	// Auth is goweb's "auth:" section (providers, session_ttl), read by auth.FromEnv at start.
	// Without it the app signs in with local accounts.
	Auth any `yaml:"auth"`

	raw []byte // the accepted body: the sign-in providers are read from exactly this
}

// live is what may change while the app runs; the rest waits for a restart.
type live struct {
	lang     string
	clusters []clusterConfig
	own      []string
	stale    time.Duration
}

func (c fileConfig) live() live {
	return live{lang: c.Lang, clusters: c.Clusters, own: c.OwnImages, stale: time.Duration(c.StaleHours) * time.Hour}
}

func (c fileConfig) location() *time.Location {
	l, err := time.LoadLocation(c.TimeZone)
	if err != nil {
		return time.UTC // parseConfig refuses a bad zone; never reached
	}
	return l
}

// defaultConfig is the configuration without a file.
func defaultConfig() fileConfig {
	c, _ := parseConfig(nil)
	return c
}

// parseConfig decodes and validates inspeciona.yaml. It needs no secret: the worker and the CLI parse
// the same file without the web's session secret (secrets resolve where they are used).
func parseConfig(b []byte) (fileConfig, error) {
	var c fileConfig
	if err := confkit.Decode(b, &c); err != nil {
		return c, err
	}
	c.raw = b
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	if c.Lang == "" {
		c.Lang = "en"
	}
	if c.Family == "" {
		c.Family = defaultFamily
	}
	if c.TimeZone == "" {
		c.TimeZone = "America/Sao_Paulo"
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = 365
	}
	if c.StaleHours == 0 {
		c.StaleHours = 30 // a daily collection, with room for a late one
	}
	switch {
	case c.BaseURL != "" && !strings.HasPrefix(c.BaseURL, "https://"):
		return c, errors.New("base_url must be an https URL (the sign-in cookies are Secure)")
	case translations[c.Lang] == nil:
		return c, fmt.Errorf("lang must be pt or en, got %q", c.Lang)
	case c.Family != "bolha" && c.Family != "gcn":
		return c, fmt.Errorf("family must be bolha or gcn, got %q", c.Family)
	case c.RetentionDays < 30 || c.RetentionDays > 3650:
		return c, errors.New("retention_days must be 30-3650")
	case c.StaleHours < 1 || c.StaleHours > 24*31:
		return c, errors.New("stale_hours must be 1-744")
	}
	for _, err := range []error{checkClusters(c.Clusters), checkOwnImages(c.OwnImages), c.Collect.fill()} {
		if err != nil {
			return c, err
		}
	}
	if _, err := time.LoadLocation(c.TimeZone); err != nil {
		return c, fmt.Errorf("timezone: %q is not a zone like America/Sao_Paulo", c.TimeZone)
	}
	if _, err := auth.ParseProxies(strings.Join(c.TrustedProxies, ",")); err != nil {
		return c, fmt.Errorf("trusted_proxies: %w", err)
	}
	if err := c.Metrics.Check(); err != nil {
		return c, err
	}
	if err := c.Feedback.Check(); err != nil {
		return c, err
	}
	for _, check := range configChecks {
		if err := check(c); err != nil {
			return c, err
		}
	}
	return c, checkEnvKeys(b)
}

// checkEnvKeys looks at every *_env key in the file, at any depth (auth providers'
// client_id_env, vigia_central.token_env, an app's own): each names a variable of its own. Never
// one of the app's fixed variables (a key would send INSPECIONA_DB or INSPECIONA_SECRET where its own
// secret goes), and never the same as another key (two secrets in one variable). The error names
// the keys, and the variable only when it is one of the app's own names, never a value.
func checkEnvKeys(b []byte) error {
	var doc any
	if err := confkit.Decode(b, &doc); err != nil {
		return err // parseConfig decoded it already; not reached
	}
	reserved := map[string]bool{}
	for _, group := range [][]string{bootstrapEnv, secretEnv} {
		for _, n := range group {
			reserved[envPrefix+"_"+n] = true
		}
	}
	for _, r := range retiredEnv {
		reserved[envPrefix+"_"+r.name] = true
	}
	seen := map[string]string{} // variable → the key that named it first
	var walk func(path string, v any) error
	walk = func(path string, v any) error {
		switch v := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys) // the same error every time
			for _, k := range keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				name, isString := v[k].(string)
				if !strings.HasSuffix(k, "_env") || !isString {
					if err := walk(p, v[k]); err != nil {
						return err
					}
					continue
				}
				name = strings.TrimSpace(name)
				switch {
				case name == "":
				case reserved[name]:
					return fmt.Errorf("%s: %s is %s's own variable for something else; name a variable of its own", p, name, appName)
				case seen[name] != "":
					return fmt.Errorf("%s: names the same variable as %s; each secret needs its own variable", p, seen[name])
				default:
					seen[name] = p
				}
			}
		case []any:
			for i, e := range v {
				if err := walk(fmt.Sprintf("%s[%d]", path, i), e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk("", doc)
}

// openConfig reads the file, with its last good copy in the database (lg): a restart on a
// broken file starts on the last good one, and says so. No path: the defaults, no reloader.
func openConfig(path string, lg confkit.LastGood) (*confkit.Reloader[fileConfig], fileConfig, error) {
	if path == "" {
		return nil, defaultConfig(), nil
	}
	rl, err := confkit.NewReloader(path, confkit.Options{LastGood: lg}, parseConfig)
	if err != nil {
		return nil, fileConfig{}, fmt.Errorf("%s_CONFIG %s: %v", envPrefix, path, err)
	}
	c, st := rl.Current()
	if st.FromLastGood {
		log.Printf("config: %s refused (%v): running on the last good copy", path, st.Err)
	} else {
		log.Printf("config: %s (%s)", path, st.Digest)
	}
	return rl, c, nil
}

// restartOnly names the settings of next that differ from now and wait for a restart.
func restartOnly(now, next fileConfig) []string {
	var out []string
	add := func(changed bool, key string) {
		if changed {
			out = append(out, key)
		}
	}
	add(now.BaseURL != next.BaseURL, "base_url")
	add(now.Family != next.Family, "family")
	add(now.TimeZone != next.TimeZone, "timezone")
	add(strings.Join(now.TrustedProxies, ",") != strings.Join(next.TrustedProxies, ","), "trusted_proxies")
	add(fmt.Sprint(now.Auth) != fmt.Sprint(next.Auth), "auth")
	add(now.Metrics != next.Metrics, "metrics")
	add(!reflect.DeepEqual(now.Feedback, next.Feedback), "feedback")
	add(now.Updates.On() != next.Updates.On(), "updates")
	for _, f := range restartKeys {
		out = append(out, f(now, next)...)
	}
	return out
}

// authEnv is the environment as goweb's auth.FromEnv sees it: the settings come from the file
// (base_url, trusted_proxies, the auth section in authFile), the secrets from the environment.
// The variables goweb would read as settings refuse the start (loadEnv); they are hidden here
// too, so nothing but the file reaches the sign-in.
func authEnv(c fileConfig, authFile string) func(string) string {
	setting := map[string]bool{}
	for _, r := range retiredEnv {
		setting[envPrefix+"_"+r.name] = true
	}
	return func(k string) string {
		switch k {
		case envPrefix + "_BASE_URL":
			return c.BaseURL
		case envPrefix + "_TRUSTED_PROXIES":
			return strings.Join(c.TrustedProxies, ",")
		case envPrefix + "_AUTH_CONFIG":
			return authFile
		case envPrefix + "_AUTH":
			if authFile == "" {
				return "local" // no auth section: local accounts, the app works on its own
			}
			return ""
		}
		if setting[k] {
			return ""
		}
		return os.Getenv(k)
	}
}

// authConfig builds the sign-in from the accepted file (the last good copy included: the
// providers are read from c.raw, written to a private temporary file for auth.FromEnv) and the
// secrets INSPECIONA_SECRET and INSPECIONA_AUTH_KEY.
func authConfig(c fileConfig, dataDir string) (auth.Config, error) {
	if c.BaseURL == "" {
		return auth.Config{}, errors.New("base_url is required in the config file (the public https address)")
	}
	authFile := ""
	if c.Auth != nil {
		f, err := os.CreateTemp("", appName+"-auth-*.yaml") // 0600
		if err != nil {
			return auth.Config{}, err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(c.raw)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return auth.Config{}, err
		}
		authFile = f.Name()
	}
	ac, err := auth.FromEnv(envPrefix, authEnv(c, authFile), dataDir)
	if err != nil {
		// FromEnv names its temporary path; say which file it really is
		if authFile != "" {
			return ac, errors.New(strings.ReplaceAll(err.Error(), authFile, "the config file"))
		}
		return ac, err
	}
	ac.App = appName // not FromEnv's lower-cased prefix, which turns "-" into "_"
	// goweb reads a local provider's proxies from its own entry in auth:; the file's
	// trusted_proxies count for it too, so the sign-in limits see the real client
	if l, ok := localProvider(ac); ok && len(l.TrustedProxies) == 0 {
		l.TrustedProxies, _ = auth.ParseProxies(strings.Join(c.TrustedProxies, ",")) // checked by parseConfig
	}
	return ac, nil
}

// signInDB puts the accounts, API tokens, ended sessions and failed sign-ins in INSPECIONA_AUTH_DB
// when it is set, so several replicas of the panel answer as one (goweb decision 0021); without
// it they stay in the data directory. What the files hold comes in the first time. The server
// and the command line both go through here: a command left on the files would change an account
// nobody reads. Call close when done.
func signInDB(e envConfig, ac *auth.Config, t *auth.Tokens) (close func(), err error) {
	if e.authDB == "" {
		return func() {}, nil
	}
	d, err := authdb.Setup(e.authDB, ac, t)
	if err != nil {
		return nil, fmt.Errorf("%s_AUTH_DB: %w", envPrefix, err)
	}
	return func() { d.SQL.Close() }, nil
}

// localProvider is the local accounts provider of ac, if there is one.
func localProvider(ac auth.Config) (*auth.Local, bool) {
	ps := ac.Providers
	if len(ps) == 0 && ac.Provider != nil {
		ps = []auth.Provider{ac.Provider}
	}
	for _, p := range ps {
		if l, ok := p.(*auth.Local); ok {
			return l, true
		}
	}
	return nil, false
}
