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
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/collect"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/kube"
	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// runCollect is `inspeciona collect`: it reads the reports of the cluster it runs in and sends
// them to the panel. It opens no database and serves nothing. A source it can't read is logged
// and sent as not read; only a collection the panel did not take is a failure.
func runCollect(args []string, out io.Writer) error {
	fs := flag.NewFlagSet(appName+" collect", flag.ContinueOnError)
	fs.SetOutput(out)
	from := fs.String("from", "", "read the reports from a folder of .jsonl.gz files instead of the cluster")
	dry := fs.Bool("dry-run", false, "read and count, send nothing")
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
	token := ""
	if !*dry {
		if c.URL == "" {
			return errors.New("the config file has no collect section (--dry-run needs none)")
		}
		if token = strings.TrimSpace(os.Getenv(c.TokenEnv)); token == "" {
			return fmt.Errorf("%s is empty: it holds the panel's token", c.TokenEnv)
		}
	}
	var r kube.Reader = kube.Dir(*from)
	if *from == "" {
		in, err := kube.InCluster(c.KubeBench.Namespace, c.KubeBench.Selector, c.KubeBench.Container)
		if err != nil {
			return err
		}
		r = in
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	started := time.Now()
	o := collect.Options{Severities: c.Severities, UnknownScore: c.UnknownScore}
	res := collect.Read(ctx, r, o)
	for _, k := range wire.Kinds {
		if err := res.Problems[k]; err != nil {
			log.Printf("collect: %s not read in full: %v", k, err)
			continue
		}
		s := res.Sources[k]
		log.Printf("collect: %s reports=%d critical=%d high=%d medium=%d low=%d unknown=%d", k, s.Reports, s.Totals.Critical, s.Totals.High, s.Totals.Medium, s.Totals.Low, s.Totals.Unknown)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if *dry {
		parts, err := collect.Parts(res.Items, collect.PartSize)
		if err != nil {
			return err
		}
		log.Printf("collect: dry run, items=%d parts=%d", len(res.Items), len(parts))
		return nil
	}
	s := &collect.Sender{URL: c.URL, Token: token, Version: version}
	id, parts, err := s.Send(ctx, c.Cluster, started, o, res)
	if err != nil {
		return fmt.Errorf("collection %d: %w", id, err)
	}
	log.Printf("collect: collection=%d sent, items=%d parts=%d seconds=%d", id, len(res.Items), parts, int(time.Since(started).Seconds()))
	return nil
}
