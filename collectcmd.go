package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/collect"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/kube"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// readLimit is for reading one cluster: one that answers slowly, or never, is delivered as not read
// and leaves time for the others. deploy/collector.yaml's activeDeadlineSeconds counts on it.
var readLimit = 5 * time.Minute

// runCollect is `inspeciona collect`: it reads the reports of the cluster it runs in, or of each
// cluster in its file (docs/decisions/0009), and sends them to the panel. It opens no database and serves nothing. A source it can't read is logged
// and sent as not read. What fails the command: a collection the panel did not take, and a cluster
// of which nothing at all could be read (its access ended, or it can't be reached).
func runCollect(args []string, out io.Writer) error {
	fs := flag.NewFlagSet(appName+" collect", flag.ContinueOnError)
	fs.SetOutput(out)
	from := fs.String("from", "", "read the reports from a folder of .jsonl.gz files instead of the cluster")
	dry := fs.Bool("dry-run", false, "read and count, send nothing")
	only := fs.String("cluster", "", "only this cluster of the config file's collect.clusters")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := defaultConfig()
	path := getenv("CONFIG", "")
	if path != "" {
		b, err := confkit.Read(path)
		if err != nil {
			return fmt.Errorf("%s_CONFIG: %v", envPrefix, err)
		}
		if cfg, err = parseConfig(b); err != nil {
			return fmt.Errorf("%s_CONFIG %s: %v", envPrefix, path, err)
		}
	}
	c := cfg.Collect
	if !*dry && c.URL == "" {
		return errors.New("the config file has no collect section (--dry-run needs none)")
	}
	targets := c.targets()
	if *only != "" {
		targets = slices.DeleteFunc(targets, func(t targetConfig) bool { return t.Name != *only })
		if len(targets) == 0 {
			return fmt.Errorf("--cluster %s is not in the config file's collect section", *only)
		}
	}
	if *from != "" && len(targets) > 1 {
		return errors.New("--from is one cluster's folder: say which with --cluster")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// one after the other, and one that fails does not stop the rest
	var failed []error
	servers := map[string]string{} // API server → the cluster read there
	for _, t := range targets {
		if err := collectOne(ctx, c, t, *from, *dry, servers); err != nil {
			if t.Name != "" {
				err = fmt.Errorf("cluster %s: %w", t.Name, err)
			}
			failed = append(failed, err)
			if len(targets) > 1 {
				log.Printf("collect: %v", err)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(failed...)
}

// collectOne reads one cluster and delivers it.
func collectOne(ctx context.Context, c collectConfig, t targetConfig, from string, dry bool, servers map[string]string) error {
	token := ""
	if !dry {
		if token = strings.TrimSpace(os.Getenv(t.TokenEnv)); token == "" {
			return fmt.Errorf("%s is empty: it holds the panel's token", t.TokenEnv)
		}
	}
	var r kube.Reader = kube.Dir(from)
	if from == "" {
		var (
			in  *kube.Cluster
			err error
			kb  = t.KubeBench
		)
		if t.Kubeconfig != "" {
			in, err = kube.FromKubeconfig(t.Kubeconfig, t.Context, kb.Namespace, kb.Selector, kb.Container)
		} else {
			in, err = kube.InCluster(kb.Namespace, kb.Selector, kb.Container)
		}
		if err != nil {
			return err
		}
		if other, ok := servers[in.URL]; ok { // two names would be two histories of one cluster
			return fmt.Errorf("it is the same cluster as %s", other)
		}
		servers[in.URL] = t.Name
		r = in
	}
	tag := "collect:"
	if t.Name != "" {
		tag = "collect: cluster=" + t.Name
	}
	started := time.Now()
	o := collect.Options{Severities: c.Severities, UnknownScore: c.UnknownScore}
	rctx, cancel := context.WithTimeout(ctx, readLimit)
	res := collect.Read(rctx, r, o)
	cancel()
	for _, k := range wire.Kinds {
		if err := res.Problems[k]; err != nil {
			log.Printf("%s %s not read in full: %v", tag, k, err)
			continue
		}
		s := res.Sources[k]
		log.Printf("%s %s reports=%d critical=%d high=%d medium=%d low=%d unknown=%d", tag, k, s.Reports, s.Totals.Critical, s.Totals.High, s.Totals.Medium, s.Totals.Low, s.Totals.Unknown)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var nothing error // said after delivering: the panel shows it too
	if len(res.Problems) == len(wire.Kinds) {
		nothing = errors.New("nothing could be read")
	}
	if dry {
		parts, err := collect.Parts(res.Items, collect.PartSize)
		if err != nil {
			return err
		}
		log.Printf("%s dry run, items=%d parts=%d", tag, len(res.Items), len(parts))
		return nothing
	}
	s := &collect.Sender{URL: c.URL, Token: token, Version: version}
	id, parts, err := s.Send(ctx, t.Name, started, o, res)
	if err != nil {
		return fmt.Errorf("collection %d: %w", id, err)
	}
	log.Printf("%s collection=%d sent, items=%d parts=%d seconds=%d", tag, id, len(res.Items), parts, int(time.Since(started).Seconds()))
	return nothing
}
