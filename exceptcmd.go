package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/inspeciona/internal/wire"
)

// runException is `inspeciona exception add|list|delete`: the exceptions from the command line, for
// the ones a deployment brings along.
// It uses the same database and config file as the panel.
func runException(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: inspeciona exception add [--resource registry/path/] [--ident CVE-...] [--kind KIND] [--cluster name] --reason text | list | delete ID")
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	st, err := openStore(e.db)
	if err != nil {
		return err
	}
	defer st.Close()
	_, cfg, err := openConfig(e.config, nil)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch args[0] {
	case "list":
		es, err := st.exceptions(ctx)
		if err != nil {
			return err
		}
		for _, x := range es {
			fmt.Fprintf(out, "%d\tcluster=%s\tresource=%s\tident=%s\tkind=%s\tone=%v\t%s\n", x.ID, orAll(x.Cluster), orAll(x.Resource), orAll(x.Ident), orAll(x.Kind), x.Key != "", x.Reason)
		}
		return nil
	case "delete":
		if len(args) != 2 {
			return errors.New("usage: inspeciona exception delete ID")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return errors.New("the ID is a number (inspeciona exception list)")
		}
		if err := st.deleteException(ctx, id); err != nil {
			return err
		}
		audit("cli", "exception-delete", "exception", id)
		return nil
	case "add":
		fs := flag.NewFlagSet("exception add", flag.ContinueOnError)
		fs.SetOutput(out)
		x := exception{CreatedBy: "cli"}
		fs.StringVar(&x.Cluster, "cluster", "", "a cluster's name from the config file; empty = every cluster")
		fs.StringVar(&x.Resource, "resource", "", "an image (no tag) or namespace/Type/name, or everything under a prefix ending in /")
		fs.StringVar(&x.Ident, "ident", "", "a CVE, check, rule or control")
		fs.StringVar(&x.Kind, "kind", "", "one kind ("+strings.Join(wire.Kinds, ", ")+"); empty = every kind")
		fs.StringVar(&x.Reason, "reason", "", "why it is expected")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		x, field, code := checkException(x, cfg.Clusters)
		if field != "" {
			return fmt.Errorf("exception: %s is %s", field, strings.ReplaceAll(code, "_", " "))
		}
		x, err := st.addException(ctx, x, time.Now())
		if err != nil {
			return err
		}
		auditException(x)
		fmt.Fprintf(out, "exception %d added\n", x.ID)
		return nil
	}
	return fmt.Errorf("unknown exception command %q (add, list, delete)", args[0])
}

func orAll(s string) string {
	if s == "" {
		return "*"
	}
	return s
}
