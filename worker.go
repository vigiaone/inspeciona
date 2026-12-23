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
	"strconv"
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
)

// The worker (`inspeciona worker`): the same image as the panel, in its own container, with the
// background work (goweb decision 0006). Its schedule lives in the database (goweb jobs): the
// default below is written on the first tick. Nothing is in cron. It reads the config file again
// between ticks.
//
// It stores the collections the API received (a job each, queued by the finish) and once a day
// clears what is old. It never talks to a cluster.

const (
	jobProcess = "process" // stores one collection
	jobUpkeep  = "upkeep"  // the periodic job (the schedule's every_hours/minute)
	jobDaily   = "daily"   // the schedule's daily job: off by default, runs the same code as upkeep

	workerTick  = 30 * time.Second
	workerLease = 10 * time.Minute // a job longer than this is taken as dead and run again
)

type worker struct {
	st   *store
	rl   *confkit.Reloader[fileConfig] // nil without a file
	cfg  fileConfig
	now  func() time.Time
	logw io.Writer
}

// runWorker is `inspeciona worker [--once]`.
func runWorker(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet(appName+" worker", flag.ContinueOnError)
	fs.SetOutput(errw)
	once := fs.Bool("once", false, "one tick and exit (debugging)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	e, err := loadEnv()
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	if e.authDB != "" { // the worker talks to the outside: it must not be able to write an account
		fmt.Fprintf(errw, "%s_AUTH_DB is the panel's: remove it from the worker's environment\n", envPrefix)
		return 2
	}
	st, err := openStore(e.db)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer st.Close()
	rl, cfg, err := openConfig(e.config, confkit.DBLastGood{DB: st.db})
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	w := &worker{st: st, rl: rl, cfg: cfg, now: time.Now, logw: errw}
	if *once {
		if w.runner().TickOnce(context.Background()) {
			return 0
		}
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, start := range workerStarts { // optional parts (report.go)
		if err := start(ctx, w, e.listen); err != nil {
			fmt.Fprintln(errw, err)
			return 2
		}
	}
	log.Printf("%s %s worker started", appName, version)
	w.runner().Run(ctx)
	return 0
}

// runner is goweb's jobs loop with this app's jobs.
func (w *worker) runner() *jobs.Runner {
	return &jobs.Runner{
		Store:    w.st.jobs,
		Periodic: jobUpkeep,
		Daily:    jobDaily,
		Default:  jobs.Schedule{EveryHours: 24, Minute: 0, TZ: w.cfg.TimeZone}, // once a day, at midnight
		LastRun: func() (time.Time, error) {
			return w.st.lastUpkeep(context.Background())
		},
		BeforeTick: func(now time.Time) {
			w.reload()
			if err := w.st.retryLost(context.Background(), now); err != nil {
				log.Printf("queue: %v", err)
			}
		},
		Handlers: map[string]jobs.Handler{jobProcess: w.process, jobUpkeep: w.upkeep, jobDaily: w.upkeep},
		Now:      w.now,
		Tick:     workerTick,
		Lease:    workerLease,
	}
}

// reload takes a changed config file between jobs; a broken one is refused and the one in
// force stays (logged once per bad file).
func (w *worker) reload() {
	if w.rl == nil {
		return
	}
	_, before := w.rl.Current()
	changed, err := w.rl.Check()
	if err != nil {
		if before.Err == nil || before.Err.Error() != err.Error() {
			log.Printf("config: %s refused, keeping the one in force: %v", before.Path, err)
		}
		return
	}
	if changed {
		next, _ := w.rl.Current()
		if wait := restartOnly(w.cfg, next); len(wait) > 0 {
			log.Printf("config: %s changed; it takes effect on restart", strings.Join(wait, ", "))
		}
	}
}

// process stores one collection (its id is the job's payload).
func (w *worker) process(ctx context.Context, j *jobs.Job, _ jobs.Schedule) (string, bool) {
	id, err := strconv.ParseInt(j.Payload, 10, 64)
	if err != nil {
		return "bad collection id", false
	}
	ctx = context.WithoutCancel(ctx) // it takes a second or two: a stopping worker finishes it
	c, err := w.st.processCollection(ctx, id, w.now())
	if err != nil {
		log.Printf("collection %d: %v", id, err)
		code := "" // stays queued and is tried again (retryLost)
		switch {
		case errors.Is(err, errParts):
			code = "parts"
		case errors.Is(err, errFull):
			code = "full"
		}
		if code != "" {
			if err := w.st.failCollection(ctx, id, code, w.now()); err != nil {
				log.Printf("collection %d: %v", id, err)
			}
		}
		return "could not be stored (see the worker's log)", false // never the error's text on the page
	}
	log.Printf("collection %d: %s", id, c.describe())
	return c.describe(), true
}

// config is the settings in force: the file's last good copy.
func (w *worker) config() fileConfig {
	if w.rl == nil {
		return w.cfg
	}
	cfg, _ := w.rl.Current()
	return cfg
}

// upkeep deletes what is past retention_days and gives up collections that never finished.
func (w *worker) upkeep(ctx context.Context, _ *jobs.Job, _ jobs.Schedule) (string, bool) {
	n, err := w.st.upkeep(ctx, time.Duration(w.config().RetentionDays)*24*time.Hour, w.now())
	if err != nil {
		log.Printf("upkeep: %v", err)
		return "database error (see the worker's log)", false
	}
	return fmt.Sprintf("%d rows removed", n), true
}
