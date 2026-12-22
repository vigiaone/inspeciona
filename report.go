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
// The template queues nothing: the wiring is here, inert until configured.

import (
	"context"
	"database/sql"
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
