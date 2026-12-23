package main

// Reporting to vigia, the family's central platform (goweb decision 0013), and the headless
// mode that goes with it. Everything about it is in this file, plus its YAML keys
// (vigia_central, panel, instance) and its queue table (registered below). It is off by default:
// without vigia_central the app never sends anything.
//
// An app that will never report removes it: delete this file and report_test.go, the
// `reportKeys` line in config.go's fileConfig and the keys in config.example.yaml. It plugs in
// through init below; nothing else calls it. An existing PostgreSQL database keeps the
// goweb-report migration as applied, harmless (pgkit applies by name and ignores names it no
// longer lists).
//
// What the app reports is up to it: each kind's data is a Go type in goweb/report
// (report.KindRastreiaFinding, report.RegistraRound...), agreed with the platform. To report,
// add the component's kinds there first, then queue items in the same transaction as the change
// they describe: rep.Store.Enqueue(ctx, tx, report.Item{Kind: ..., Key: ..., At: ..., Data: ...}).
// Here: reportCluster, after each collection (decision 0008).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
)

func init() {
	// the queue table, after the app's own migrations (they only append)
	optionalSQLite = append(optionalSQLite, report.Schema)
	optionalPG = append(optionalPG, report.PostgresMigrations...)
	configChecks = append(configChecks, func(c fileConfig) error { return c.reportKeys.check() })
	restartKeys = append(restartKeys, func(now, next fileConfig) []string {
		if now.reportKeys.differs(next.reportKeys) {
			return []string{"vigia_central/panel/instance"}
		}
		return nil
	})
	panelChecks = append(panelChecks, refuseHeadlessPanel)
	workerStarts = append(workerStarts, func(ctx context.Context, w *worker, listen string) error {
		if w.cfg.VigiaCentral.Enabled() {
			w.st.queueCluster = w.reportCluster // queued here, sent by the reporter below
		}
		return startReporting(ctx, w.cfg, w.st.db, listen, w.pulse)
	})
}

// reportKeys are the file's keys for reporting (inline in fileConfig):
//
//	vigia_central:
//	  url: https://central.example
//	  token_env: VIGIA_CENTRAL_TOKEN   # the variable's name; it must start with VIGIA_CENTRAL_
//	panel: false                       # headless: no web panel, the worker collects and reports
//	instance: main                     # which installation, for the platform (default: host name)
type reportKeys struct {
	VigiaCentral report.Settings `yaml:"vigia_central"`
	Panel        *bool           `yaml:"panel"`
	Instance     string          `yaml:"instance"`
}

func (k reportKeys) check() error {
	if err := k.VigiaCentral.Check("vigia_central"); err != nil {
		return err
	}
	if k.headless() && !k.VigiaCentral.Enabled() {
		return errors.New("panel: false (headless) needs vigia_central: without a panel and without reporting nobody sees the app's work")
	}
	return nil
}

func (k reportKeys) headless() bool { return k.Panel != nil && !*k.Panel }

func (k reportKeys) differs(o reportKeys) bool {
	return k.VigiaCentral != o.VigiaCentral || k.headless() != o.headless() || k.Instance != o.Instance
}

// refuseHeadlessPanel stops `inspeciona` (the web panel) in a headless installation.
func refuseHeadlessPanel(c fileConfig) error {
	if c.headless() {
		return fmt.Errorf("panel: false in the config file: this installation is headless; run only `%s worker`", appName)
	}
	return nil
}

// startReporting runs the reporter in the worker when vigia_central is set, and in a headless
// installation the worker's /healthz on a loopback address (the container healthcheck), with
// the reporter's state and the worker's pulse. Settings changes take effect on restart.
func startReporting(ctx context.Context, c fileConfig, db *sql.DB, listen string, pulse func() error) error {
	if !c.VigiaCentral.Enabled() {
		return nil
	}
	token, err := c.VigiaCentral.Token("vigia_central", os.Getenv) // read here, the only place that uses it
	if err != nil {
		return err
	}
	instance := c.Instance
	if instance == "" {
		instance, _ = os.Hostname()
	}
	rep := &report.Reporter{Store: &report.Store{DB: db}, URL: c.VigiaCentral.URL, Token: token, Component: appName,
		AppVersion: version, Instance: instance, Log: func(m string) { log.Print("report: " + m) }}
	go rep.Run(ctx)
	log.Printf("report: sending to %s", c.VigiaCentral.URL)
	if !c.headless() {
		return nil
	}
	if err := report.CheckLoopback(listen); err != nil {
		return fmt.Errorf("panel: false: %s_LISTEN: %w", envPrefix, err)
	}
	srv := &http.Server{Addr: listen, Handler: report.Health(rep, time.Hour, pulse),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("headless health: %v", err)
		}
	}()
	return nil
}

// reportCluster is the store's queueCluster: after each collection, the cluster's summary (goweb
// report.InspecionaCluster, keyed by the cluster's name in the file) in the collection's
// transaction. Counts only: which image or workload is vulnerable, and to what, never leaves this
// installation; the platform links to the panel for it (decision 0008).
func (w *worker) reportCluster(ctx context.Context, tx *sql.Tx, c collection) error {
	counts, err := w.st.countsOn(ctx, tx)
	if err != nil {
		return err
	}
	r := report.InspecionaCluster{At: c.Finished.UTC(), State: c.State, FirstCollection: c.Seed,
		Unscanned: len(c.Unscanned), Appeared: c.New, Resolved: c.Gone}
	if c.State == colPartial {
		r.NotRead = c.Missing()
	}
	if n := counts[c.Cluster]; n != nil {
		r.Open, r.New, r.ByKind = n.Open, n.New, n.ByKind
	}
	one := func(into *int, cond string, args ...any) error {
		return tx.QueryRowContext(ctx, w.st.q(`SELECT COUNT(*) FROM images WHERE cluster = ? AND gone_at IS NULL`+cond), append([]any{c.Cluster}, args...)...).Scan(into)
	}
	if err := one(&r.Images, ""); err != nil {
		return err
	}
	if own := w.config().OwnImages; len(own) > 0 {
		cond, args := rebuildCond(own)
		if err := one(&r.Rebuild, ` AND `+cond, args...); err != nil {
			return err
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return (&report.Store{DB: w.st.db}).Enqueue(ctx, tx, report.Item{Kind: report.KindInspecionaCluster, Key: c.Cluster, At: r.At, Data: data})
}

// pulse is the worker's own check for the headless health: alive within three ticks.
func (w *worker) pulse() error {
	seen, err := w.st.jobs.WorkerLastSeen()
	if err != nil {
		return errors.New("database unavailable")
	}
	if w.now().Sub(seen) > 3*workerTick {
		return errors.New("the worker has not ticked recently")
	}
	return nil
}
