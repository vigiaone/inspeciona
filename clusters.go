package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// clusterConfig is one cluster the panel takes collections from.
type clusterConfig struct {
	Name string `yaml:"name"` // in the database and in the scope of its collector's token: renaming it starts a new history
}

// kubeBench is where a cluster runs kube-bench.
type kubeBench struct {
	Namespace string `yaml:"namespace"`
	Selector  string `yaml:"selector"`
	Container string `yaml:"container"`
}

// targetConfig is one cluster a collector reads. Without a kubeconfig it is the one the collector
// runs in. The access stays with the collector: the panel's file has none (docs/decisions/0009).
type targetConfig struct {
	Name       string     `yaml:"name"`       // its name in the panel's file
	Kubeconfig string     `yaml:"kubeconfig"` // the path of a kubeconfig file
	Context    string     `yaml:"context"`    // a context of it; default: its current-context
	TokenEnv   string     `yaml:"token_env"`  // default: collect.token_env
	KubeBench  *kubeBench `yaml:"kube_bench"` // default: collect.kube_bench
}

// collectConfig is the "collect:" section, read only by `inspeciona collect`.
// The panel and the collector are the same program with a file each (docs/decisions/0005).
type collectConfig struct {
	URL     string `yaml:"url"`     // the panel's address
	Cluster string `yaml:"cluster"` // the name, in the panel's file, of the cluster the collector runs in
	// Clusters, instead of Cluster: one collector for several
	Clusters []targetConfig `yaml:"clusters"`
	TokenEnv string         `yaml:"token_env"` // the variable with a token holding only collections:write
	// Severities whose vulnerabilities are listed one by one; the rest is only counted
	Severities []string `yaml:"severities"`
	// UnknownScore lists an unrated vulnerability from this CVSS score up (0: none). They come and
	// go every day as the vulnerability databases change, so they are off unless asked for.
	UnknownScore float64   `yaml:"unknown_score"`
	KubeBench    kubeBench `yaml:"kube_bench"`
}

// targets are the clusters to read, in the file's order, with the defaults filled in.
func (c collectConfig) targets() []targetConfig {
	if len(c.Clusters) == 0 {
		return []targetConfig{{Name: c.Cluster, TokenEnv: c.TokenEnv, KubeBench: &c.KubeBench}}
	}
	out := slices.Clone(c.Clusters)
	for i := range out {
		if out[i].TokenEnv == "" {
			out[i].TokenEnv = c.TokenEnv
		}
		kb := c.KubeBench
		if o := out[i].KubeBench; o != nil {
			kb = *o
			kb.fill()
		}
		out[i].KubeBench = &kb
	}
	return out
}

func (k *kubeBench) fill() {
	if k.Namespace == "" {
		k.Namespace = "security"
	}
	if k.Selector == "" {
		k.Selector = "app=kube-bench"
	}
}

// clusterName fits in a token's scope (cluster:<name>, goweb auth.ValidScope).
var clusterName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// clusterScope is what a collector's token holds, besides collections:write, to deliver for a
// cluster: a stolen token can't write another's (docs/decisions/0005).
func clusterScope(name string) string { return "cluster:" + name }

func hasCluster(cs []clusterConfig, name string) bool {
	return slices.ContainsFunc(cs, func(c clusterConfig) bool { return c.Name == name })
}

func checkClusters(cs []clusterConfig) error {
	seen := map[string]bool{}
	for i, c := range cs {
		if !clusterName.MatchString(c.Name) {
			return fmt.Errorf("clusters[%d].name: a letter, then a-z, 0-9 and -, up to 31", i)
		}
		if seen[c.Name] {
			return fmt.Errorf("clusters: %q is there twice", c.Name)
		}
		seen[c.Name] = true
	}
	return nil
}

// checkOwnImages: a prefix is a registry and a path, so "images/" can't match someone else's.
func checkOwnImages(ps []string) error {
	for i, p := range ps {
		if host, path, ok := strings.Cut(p, "/"); !ok || !strings.Contains(host, ".") || path == "" || !strings.HasSuffix(p, "/") {
			return fmt.Errorf("own_images[%d]: a registry and a path ending in /, like registry.example.com/images/", i)
		}
	}
	return nil
}

// fill sets the defaults and checks the section; an empty one is a panel's file.
func (c *collectConfig) fill() error {
	if c.Severities == nil {
		c.Severities = []string{"critical", "high"}
	}
	c.KubeBench.fill()
	for _, s := range c.Severities {
		if !slices.Contains(wire.Severities, s) {
			return errors.New("collect.severities: critical, high, medium, low, unknown")
		}
	}
	if c.UnknownScore < 0 || c.UnknownScore > 10 {
		return errors.New("collect.unknown_score is 0 to 10")
	}
	if c.URL == "" && c.Cluster == "" && c.TokenEnv == "" && c.Clusters == nil {
		return nil
	}
	if c.URL = strings.TrimRight(c.URL, "/"); !safeURL(c.URL) {
		return errors.New("collect.url must be an https URL (http only to this machine)")
	}
	if c.Clusters != nil {
		return c.checkTargets()
	}
	if !clusterName.MatchString(c.Cluster) {
		return errors.New("collect.cluster: a letter, then a-z, 0-9 and -, up to 31")
	}
	if c.TokenEnv == "" {
		return errors.New("collect.token_env names the variable holding the token")
	}
	return nil
}

func (c *collectConfig) checkTargets() error {
	if c.Cluster != "" || len(c.Clusters) == 0 {
		return errors.New("collect has either cluster (the one it runs in) or a list of clusters")
	}
	names, access := map[string]bool{}, map[[2]string]string{}
	for i, t := range c.targets() {
		at := fmt.Sprintf("collect.clusters[%d]", i)
		switch {
		case !clusterName.MatchString(t.Name):
			return errors.New(at + ".name: a letter, then a-z, 0-9 and -, up to 31")
		case names[t.Name]:
			return fmt.Errorf("collect.clusters: %q is there twice", t.Name)
		case t.Kubeconfig != "" && !filepath.IsAbs(t.Kubeconfig):
			return errors.New(at + ".kubeconfig: the whole path of the file, from /")
		case t.Context != "" && t.Kubeconfig == "":
			return errors.New(at + ".context goes with a kubeconfig")
		case t.TokenEnv == "":
			return errors.New(at + ".token_env (or collect.token_env) names the variable holding the panel's token")
		}
		// the same cluster under two names would be two histories of one thing
		k := [2]string{t.Kubeconfig, t.Context}
		if t.Kubeconfig != "" {
			k[0] = filepath.Clean(t.Kubeconfig)
		}
		if other, ok := access[k]; ok {
			return fmt.Errorf("collect.clusters: %q and %q are the same cluster", other, t.Name)
		}
		names[t.Name], access[k] = true, t.Name
	}
	return nil
}

// safeURL: the token goes in clear text only to this machine.
func safeURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

// checkBegin refuses a collection this panel can't take, naming the field and why.
func checkBegin(b wire.Begin, clusters []clusterConfig, now time.Time) (string, string) {
	switch {
	case b.Schema != wire.Schema:
		return "schema", "unknown"
	case !hasCluster(clusters, b.Cluster):
		return "cluster", "unknown"
	case b.StartedAt.After(now.Add(10*time.Minute)) || b.StartedAt.Before(now.Add(-24*time.Hour)):
		return "started_at", "out_of_range" // a clock that is wrong would spoil "since when"
	case len(b.Collector) > 60 || wire.Clean(b.Collector) != b.Collector:
		return "collector", "invalid"
	case b.UnknownScore < 0 || b.UnknownScore > 10:
		return "unknown_score", "out_of_range"
	}
	for i, s := range b.Listed {
		if !slices.Contains(wire.Severities, s) || slices.Contains(b.Listed[:i], s) {
			return "listed", "invalid"
		}
	}
	return "", ""
}
