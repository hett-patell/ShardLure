package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/networkshard/shardlure/internal/actor"
	"github.com/networkshard/shardlure/internal/config"
	"github.com/networkshard/shardlure/internal/ingest/cowrie"
	"github.com/networkshard/shardlure/internal/ingest/journal"
	"github.com/networkshard/shardlure/internal/netmatch"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/internal/web"
	"github.com/networkshard/shardlure/pkg/models"
	"github.com/networkshard/shardlure/tui"
)

// Build-time injected via -ldflags "-X main.version=... -X main.commit=...".
// Defaults reflect a dev build from an untagged checkout; a plain `go build`
// (make build, the shardlure.py installer) still names its commit, from the
// VCS stamp Go embeds (see vcsCommit).
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	commit = buildCommit()
	cfgPath := flag.String("config", "", "path to shardlure.yaml")
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(1)
	}
	if args[0] == "version" {
		fmt.Printf("shardlure %s (commit %s)\n", version, commit)
		return
	}

	ctx, cancel := newCommandContext(context.Background())
	defer cancel()
	path := *cfgPath
	if path == "" {
		path = os.Getenv("SHARDLURE_CONFIG")
	}
	// Recovery inspection/restoration must not load the normal config, create
	// a data directory, open/migrate a Store, or seed any runtime settings.
	if args[0] == "backup" {
		if err := runBackup(ctx, path, args[1:], os.Stdout); err != nil {
			fatal(err)
		}
		return
	}
	cfg, err := config.Load(path)
	if err != nil {
		fatal(err)
	}
	// Reporting must not run the normal writable boot path or load provider keys.
	if args[0] == "intel-yield" {
		if err := runIntelYield(ctx, cfg.DBPath(), args[1:], time.Now(), os.Stdout); err != nil {
			fatal(err)
		}
		return
	}
	if args[0] == "canary-webhook" {
		if err := runCanaryWebhook(ctx, cfg, args[1:], os.Getenv, os.Stdout); err != nil {
			fatal(err)
		}
		return
	}
	if args[0] == "decoy-ai" {
		if err := runDecoyAI(ctx, cfg, args[1:], os.Getenv, os.Stdout); err != nil {
			fatal(err)
		}
		return
	}
	// admin_ips entries may be bare IPs or CIDR ranges. Anything that parses
	// as neither would silently match no traffic (and previously did so with
	// no signal), so warn loudly rather than treat the operator's own
	// addresses as attacker telemetry.
	if bad := netmatch.Invalid(cfg.AdminIPs); len(bad) > 0 {
		fmt.Fprintf(os.Stderr, "warning: ignoring unparseable admin_ips entries (not an IP or CIDR): %s\n", strings.Join(bad, ", "))
	}
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		fatal(err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		if errors.Is(err, store.ErrDatabaseOwner) {
			if hint := databaseOwnerHint(cfg.DBPath()); hint != "" {
				err = fmt.Errorf("%w\nhint: %s", err, hint)
			}
		}
		fatal(err)
	}
	defer st.Close()

	// Runtime keystore: dashboard-saved settings live in the DB and win over
	// env vars; unset keys fall back to os.Getenv so existing env deployments
	// are unaffected. Shared by the web server and enrichment resolver.
	keys, err := settings.Load(st)
	if err != nil {
		fatal(err)
	}

	switch args[0] {
	case "ingest":
		cmdIngest(st, cfg, args[1:])
	case "actors":
		cmdActors(st, args[1:])
	case "actor":
		cmdActor(st, args[1:])
	case "campaigns":
		cmdCampaigns(st, args[1:])
	case "campaign":
		cmdCampaign(st, args[1:])
	case "scripts":
		cmdScripts(st, args[1:])
	case "reclassify":
		cmdReclassify(st, cfg, args[1:])
	case "dashboard", "dash", "tui":
		if err := tui.Run(st, cfg.DBPath()); err != nil {
			fatal(err)
		}
	case "web":
		addr := "127.0.0.1:8080"
		tailscaleHint := false
		for _, a := range args[1:] {
			switch a {
			case "", " ":
				continue
			case "--tailscale":
				tailscaleHint = true
			default:
				addr = a
			}
		}
		if tailscaleHint {
			var err error
			addr, err = tailscaleBindAddress(addr, tailscaleIPv4())
			if err != nil {
				fatal(err)
			}
		}
		fmt.Printf("serving live dashboard on http://%s\n", addr)
		if tailscaleHint {
			printTailscaleURL(addr)
		}
		err := runRuntime(ctx, st, keys, cfg, runtimeOptions{Addr: addr, Tailscale: tailscaleHint})
		if err != nil {
			fatal(err)
		}
	case "live":
		if err := cmdLive(ctx, st, keys, cfg, args[1:]); err != nil {
			fatal(err)
		}
	case "run":
		// syscall.Exec below replaces this process, so the deferred st.Close()
		// in main() would never run; close the store now (the wrapper re-opens
		// it). Harmless even though the OS would reclaim the fd on exec.
		_ = st.Close()
		cmdRun(cfg)
	case "status":
		cmdStatus(st)
	case "ioc":
		cmdIOC(st)
	case "share":
		// keys is threaded in so the CLI honours the documented
		// DB > env > config precedence: an Auth-Key saved from the dashboard
		// Settings panel lives only in app_settings, so a config-only lookup
		// would report "no key" on exactly the deployments that have one.
		cmdShare(st, cfg, keys, args[1:])
	case "report":
		cmdReport(st, cfg, keys, args[1:])
	default:
		usage()
		os.Exit(1)
	}
}

// buildCommit is commit, or for a build without -ldflags the revision Go
// embedded from the checkout.
func buildCommit() string {
	if commit != "unknown" {
		return commit
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if c := vcsCommit(info.Settings); c != "" {
			return c
		}
	}
	return commit
}

// vcsCommit is the revision a build from a Git checkout embedded, short like
// the release builds' `git rev-parse --short HEAD` and marked -dirty for a
// modified tree; "" when the build carries none.
func vcsCommit(settings []debug.BuildSetting) string {
	var revision string
	var modified bool
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return ""
	}
	revision = revision[:min(7, len(revision))]
	if modified {
		revision += "-dirty"
	}
	return revision
}

func cmdIngest(st *store.Store, cfg config.Config, args []string) {
	if len(args) < 2 {
		fatal(fmt.Errorf("usage: shardlure ingest <journal|cowrie> <file.log> [--replace]"))
	}
	mode, path := args[0], args[1]
	replace := false
	for _, a := range args[2:] {
		switch a {
		case "--replace":
			replace = true
		default:
			// Fatal, not ignored: a typo like --repalce silently flipped the
			// run from replace to append, double-counting on re-ingest.
			fatal(fmt.Errorf("unknown ingest flag: %q (supported: --replace)", a))
		}
	}
	switch mode {
	case "journal":
		res, err := journal.IngestFile(st, path, cfg.AdminIPs, replace)
		if err != nil {
			fatal(err)
		}
		extras := ""
		if res.SkippedLines > 0 {
			extras += fmt.Sprintf(", skipped %d malformed sshd lines", res.SkippedLines)
		}
		if res.Duplicates > 0 {
			extras += fmt.Sprintf(", deduped %d existing events", res.Duplicates)
		}
		fmt.Printf("ingested %d events -> %d actors (skipped %d admin logins%s)\n",
			res.Events, res.Actors, res.SkippedAdmin, extras)
	case "cowrie":
		var res *cowrie.Result
		var err error
		if replace {
			res, err = cowrie.IngestFile(st, path, cfg.AdminIPs, true)
		} else {
			// Append + dedupe: safe for rotated logs (cowrie.json.YYYY-MM-DD).
			res, err = cowrie.IngestFileAppend(st, path, cfg.AdminIPs)
		}
		if err != nil {
			fatal(err)
		}
		if res.Skipped > 0 {
			fmt.Printf("ingested %d cowrie events -> %d actors (skipped %d malformed/unsupported lines)\n", res.Events, res.Actors, res.Skipped)
		} else {
			fmt.Printf("ingested %d cowrie events -> %d actors\n", res.Events, res.Actors)
		}
	default:
		fatal(fmt.Errorf("unknown ingest mode: %s (expected journal|cowrie)", mode))
	}
}

func cmdLive(ctx context.Context, st *store.Store, keys *settings.Keystore, cfg config.Config, args []string) error {
	opts := runtimeOptions{Addr: "127.0.0.1:8080", Live: true, Journal: true, CowriePath: cfg.Cowrie.JSONLog, Interval: 5 * time.Second}
	if cfg.Dashboard.Port > 0 {
		opts.Addr = fmt.Sprintf(":%d", cfg.Dashboard.Port)
	}
	for _, arg := range args {
		switch {
		case arg == "" || arg == " ":
		case arg == "--no-journal":
			opts.Journal = false
		case arg == "--tailscale":
			opts.Tailscale = true
		case strings.HasPrefix(arg, "--cowrie="):
			opts.CowriePath = strings.TrimPrefix(arg, "--cowrie=")
		case strings.HasPrefix(arg, "--interval="):
			value, err := time.ParseDuration(strings.TrimPrefix(arg, "--interval="))
			if err != nil || value <= 0 {
				return fmt.Errorf("invalid live interval")
			}
			opts.Interval = value
		case strings.HasPrefix(arg, "--"):
			return fmt.Errorf("unknown live option")
		default:
			opts.Addr = arg
		}
	}
	if opts.CowriePath == "" {
		return fmt.Errorf("cowrie path missing")
	}
	if opts.Tailscale {
		addr, err := tailscaleBindAddress(opts.Addr, tailscaleIPv4())
		if err != nil {
			return err
		}
		opts.Addr = addr
	}
	return runRuntime(ctx, st, keys, cfg, opts)
}
func runStoreBackfills(ctx context.Context, st *store.Store) {
	const (
		batchSize = 1000
		batchGap  = 250 * time.Millisecond
		errorGap  = 5 * time.Second
	)
	for ctx.Err() == nil {
		result, err := st.BackfillArtifactTimes(ctx, batchSize)
		if err == nil && result.Invalid > 0 {
			fmt.Fprintf(os.Stderr, "artifact timestamp backfill quarantined/skipped %d malformed row(s)\n", result.Invalid)
		}
		if err == nil && result.Done {
			break
		}
		wait := batchGap
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			fmt.Fprintf(os.Stderr, "artifact timestamp backfill: %v\n", err)
			wait = errorGap
		}
		if !waitForBackfill(ctx, wait) {
			return
		}
	}
	for ctx.Err() == nil {
		result, err := st.BackfillEventTimes(ctx, batchSize)
		if err == nil && result.Invalid > 0 {
			fmt.Fprintf(os.Stderr, "event timestamp backfill skipped %d malformed row(s)\n", result.Invalid)
		}
		if err == nil && result.Done {
			break
		}
		wait := batchGap
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			fmt.Fprintf(os.Stderr, "event timestamp backfill: %v\n", err)
			wait = errorGap
		}
		if !waitForBackfill(ctx, wait) {
			return
		}
	}
	for ctx.Err() == nil {
		result, err := st.BackfillLedgerTimes(ctx, batchSize)
		if err == nil && result.Invalid > 0 {
			fmt.Fprintf(os.Stderr, "submission ledger timestamp backfill skipped %d malformed row(s)\n", result.Invalid)
		}
		if err == nil && result.Done {
			return
		}
		wait := batchGap
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			fmt.Fprintf(os.Stderr, "submission ledger timestamp backfill: %v\n", err)
			wait = errorGap
		}
		if !waitForBackfill(ctx, wait) {
			return
		}
	}
}

func waitForBackfill(ctx context.Context, wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func webOptions(cfg config.Config) web.Options {
	return web.Options{
		PublicOrigin: cfg.Dashboard.PublicOrigin, TrustedProxies: append([]string(nil), cfg.Dashboard.TrustedProxies...),
		HomeLat:         cfg.Dashboard.HomeLat,
		HomeLon:         cfg.Dashboard.HomeLon,
		HomeCity:        cfg.Dashboard.HomeCity,
		HomeCountry:     cfg.Dashboard.HomeCountry,
		HomeCC:          cfg.Dashboard.HomeCC,
		GeoEnabled:      cfg.GeoIP.Enabled,
		GeoInsecureHTTP: cfg.GeoIP.InsecureHTTP,
		GeoMMDB:         cfg.GeoIP.MMDB,
		EvidenceDir:     cfg.CaptureEvidenceDir(),
		// Read-only: honeypot uptime and configured SSH listeners.
		CowrieUnit:          cfg.Cowrie.Unit,
		CanaryEnabled:       cfg.Canary.Enabled || cfg.DecoyAI.Enabled,
		BazaarAPIKey:        cfg.Intel.Bazaar.APIKey,
		BazaarEndpoint:      cfg.Intel.Bazaar.Endpoint,
		BazaarTags:          cfg.Intel.Bazaar.Tags,
		BazaarMaxBytes:      cfg.Intel.Bazaar.MaxBytes,
		BazaarFreshnessDays: cfg.Intel.Bazaar.FreshnessDays,

		// URLhaus reuses the bazaar Auth-Key (one abuse.ch account), so only
		// the non-secret knobs are passed through.
		URLhausEndpoint:   cfg.Intel.URLhaus.Endpoint,
		URLhausTags:       cfg.Intel.URLhaus.Tags,
		URLhausActiveDays: cfg.Intel.URLhaus.ActiveDays,
		URLhausAnonymous:  cfg.Intel.URLhaus.Anonymous,

		AbuseReportEnabled: cfg.Intel.AbuseIPDB.ReportEnabled,
		AbuseEndpoint:      cfg.Intel.AbuseIPDB.Endpoint,
		AbuseCategories:    cfg.Intel.AbuseIPDB.Categories,
		AbuseMinProbe:      cfg.Intel.AbuseIPDB.MinProbeScore,
		AbuseRewindowHours: cfg.Intel.AbuseIPDB.RewindowHours,
		AbuseComment:       cfg.Intel.AbuseIPDB.Comment,
		AdminIPs:           cfg.AdminIPs,
	}
}

func webOptionsWithTailscale(cfg config.Config, tailscale bool) web.Options {
	o := webOptions(cfg)
	o.TailscaleMode = tailscale
	return o
}

func cmdRun(cfg config.Config) {
	setup := findSetupScript()
	if setup == "" {
		fatal(fmt.Errorf("setup script not found; run from ShardLure checkout"))
	}
	fmt.Printf("starting ShardLure wrapper via %s\n", setup)
	if strings.HasSuffix(setup, ".py") {
		if err := syscall.Exec("/usr/bin/python3", []string{"python3", setup, "run"}, os.Environ()); err != nil {
			fatal(err)
		}
		return
	}
	if err := syscall.Exec("/bin/bash", []string{"bash", setup, "run"}, os.Environ()); err != nil {
		fatal(err)
	}
}

func findSetupScript() string {
	candidates := []string{
		"./scripts/shardlure.py",
		"../scripts/shardlure.py",
		"./scripts/shardlure",
		"../scripts/shardlure",
	}
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(base, "scripts", "shardlure.py"),
			filepath.Join(base, "..", "scripts", "shardlure.py"),
			filepath.Join(base, "scripts", "shardlure"),
			filepath.Join(base, "..", "scripts", "shardlure"),
		)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// cmdReclassify re-derives each cowrie actor's playbook from its PERSISTED
// aggregate (username corpus + event-mix flags + client banner) and upserts
// the row — no event re-scan. This is the offline complement to the ingest
// fold: the fold reclassifies an actor only when fresh events touch it, so
// long-idle actors (e.g. the 3.9k handshake-scanner backlog that predated the
// scanner playbook) never move from "unknown" until they attack again. Run
// after upgrading past a classifier change to re-label the whole archive:
//
//	shardlure reclassify cowrie          # to ShardLure's data store
//	shardlure reclassify cowrie --dry-run # report what would change
//
// Only cowrie actors are eligible: journal actors are keyed by IP with no
// event-mix bits, so there is nothing to re-derive — the corpus playbook is
// already what ingest computes.
func cmdReclassify(st *store.Store, cfg config.Config, args []string) {
	// Split source (first positional, default cowrie) from flags manually:
	// flag.FlagSet stops parsing at the first non-flag arg, so `--dry-run`
	// after `cowrie` would be silently ignored.
	src := "cowrie"
	rest := args
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		src = rest[0]
		rest = rest[1:]
	}
	if src != "cowrie" {
		fatal(fmt.Errorf("only 'cowrie' actors carry event-mix flags to re-derive; 'journal' uses its corpus playbook as-is"))
	}
	fs := flag.NewFlagSet("reclassify", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "report what would change without writing")
	if err := fs.Parse(rest); err != nil {
		fatal(err)
	}

	plan, err := planReclassify(st, actor.AdminSet(cfg.AdminIPs))
	if err != nil {
		fatal(err)
	}
	if plan.Total == 0 {
		fmt.Println("no cowrie actors to reclassify")
		return
	}

	for _, c := range plan.Changed {
		fmt.Printf("%-58s %s -> %s\n", c.Actor.ID, c.Actor.Playbook, c.Agg.Actor.Playbook)
		if !*dry {
			// Refresh derived fields the classifier may have moved on; operator
			// annotation (campaigns/notes) survives because upsert only touches
			// the fields we hand it.
			c.Actor.Playbook = c.Agg.Actor.Playbook
			c.Actor.Intent = c.Agg.Actor.Intent
			c.Actor.ProbeScore = c.Agg.Actor.ProbeScore
			c.Actor.Flags = c.Agg.Actor.Flags
			if err := st.UpsertActor(c.Actor); err != nil {
				fatal(fmt.Errorf("reclassify %s: %w", c.Actor.ID, err))
			}
		}
	}
	mode := "applied"
	if *dry {
		mode = "dry-run"
	}
	fmt.Printf("reclassify %s (%s): %d changed, %d unchanged, %d without state, %d unrebuildable of %d actors\n",
		src, mode, len(plan.Changed), plan.Unchanged, plan.MissingState, plan.Unrebuildable, plan.Total)
	if plan.Unrebuildable > 0 {
		fmt.Printf("  note: %d actor(s) produced no aggregate — nothing left to classify from "+
			"(their events aged out by retention)\n", plan.Unrebuildable)
	}
}

// reclassifyChange pairs a stored actor row with the aggregate the current
// classifier derives for it, when the two disagree on playbook.
type reclassifyChange struct {
	Actor *models.Actor
	Agg   *models.AggregatedActor
}

// reclassifyPlan accounts for EVERY cowrie actor examined. The counters must
// sum to Total: an earlier version had no bucket for actors whose aggregate
// could not be rebuilt, so it silently dropped them and printed a summary that
// did not add up (prod: 4 + 4922 + 0 against 5029 actors, 103 unexplained).
type reclassifyPlan struct {
	Total         int
	Changed       []reclassifyChange
	Unchanged     int
	MissingState  int
	Unrebuildable int
}

// planReclassify re-derives playbooks for every cowrie actor and reports what
// would change, without writing anything.
func planReclassify(st *store.Store, admin *netmatch.Set) (*reclassifyPlan, error) {
	actors, err := st.ListActors(0)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, a := range actors {
		if a.Source == models.SourceCowrie {
			ids = append(ids, a.ID)
		}
	}
	plan := &reclassifyPlan{Total: len(ids)}
	if len(ids) == 0 {
		return plan, nil
	}
	states, err := st.ActorStatesForIDs(ids)
	if err != nil {
		return nil, err
	}

	cc := actor.NewCowrieCollector(admin)
	var legacyIDs []string
	for i := range actors {
		a := &actors[i]
		if a.Source != models.SourceCowrie {
			continue
		}
		stt := states[a.ID]
		if stt == nil || stt.Actor == nil {
			plan.MissingState++
			continue
		}
		// Legacy rows (flags==0, written before schema v18) have unreliable
		// event-mix bits — seeding from them loses hasAuth/hasCommand/hasPayload
		// and wrongly downgrades real attackers into the scanner bucket (caught
		// by dry-run). Re-scan their events once, like ingest's legacy fallback.
		if stt.Actor.Flags == 0 && stt.Actor.EventCount > 0 {
			legacyIDs = append(legacyIDs, a.ID)
			continue
		}
		cc.SeedActorState(stt.Actor, stt.Users, stt.IPs)
	}
	if len(legacyIDs) > 0 {
		if err := st.IterateEventsByActorIDs(legacyIDs, func(e *models.Event) error {
			cc.Add(e)
			return nil
		}); err != nil {
			return nil, fmt.Errorf("legacy re-scan: %w", err)
		}
	}
	acc := cc.Finalize()
	byID := make(map[string]*models.AggregatedActor, len(acc))
	for _, agg := range acc {
		byID[actor.CowrieActorID(agg.Actor.PrimaryIP, agg.Actor.HASSH)] = agg
	}
	for i := range actors {
		a := &actors[i]
		if a.Source != models.SourceCowrie {
			continue
		}
		if states[a.ID] == nil || states[a.ID].Actor == nil {
			continue // already counted as MissingState
		}
		agg := byID[a.ID]
		if agg == nil {
			// A legacy row whose events retention has since deleted: the
			// re-scan found nothing, so there is no aggregate to compare and
			// no data left to classify from. Counted, never silently dropped.
			plan.Unrebuildable++
			continue
		}
		if agg.Actor.Playbook != a.Playbook {
			plan.Changed = append(plan.Changed, reclassifyChange{Actor: a, Agg: agg})
		} else {
			plan.Unchanged++
		}
	}
	return plan, nil
}

// parseActorsArgs checks --limit: 0 lists every actor (the share/report
// "0 = unbounded" idiom; ListActors reads a non-positive limit as no limit),
// 1..1000 bounds the list like the campaign commands (validateListLimit), and
// a negative value - which used to reach ListActors and silently list every
// actor too - is refused, as is a stray positional argument.
//
// The 1000 bound here is not validateListLimit's reason: ListActors has no
// cap of its own and would honour --limit=1500. It is a deliberate, documented
// narrowing (CLAUDE.md Conventions, "--limit") so every list command takes the
// same range, with 0 as the one explicit way to ask for everything; asking for
// more than 1000 gets an error pointing at 0, never a quietly shorter list.
func parseActorsArgs(args []string) (int, error) {
	fs := flag.NewFlagSet("actors", flag.ContinueOnError)
	limit := fs.Int("limit", 25, "max actors to list, 1..1000 (0 = all)")
	if err := parseCmdFlags(fs, args); err != nil {
		return 0, err
	}
	if fs.NArg() > 0 {
		return 0, fmt.Errorf("unexpected argument %q (usage: shardlure actors [--limit=N])", fs.Arg(0))
	}
	if *limit == 0 {
		return 0, nil
	}
	if err := validateListLimit(*limit); err != nil {
		return 0, fmt.Errorf("%w (or 0 for all actors)", err)
	}
	return *limit, nil
}

func cmdActors(st *store.Store, args []string) {
	limit, err := parseActorsArgs(args)
	if err != nil {
		exitCmd(err)
	}
	actors, err := st.ListActors(limit)
	if err != nil {
		fatal(err)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ACTOR\tIP\tPLAYBOOK\tEVENTS\tUSR\tRATE/h\tLAST\tCONF")
	for _, a := range actors {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%.0f\t%s\t%s\n",
			termSafe(actor.TrimActorPrefix(a.ID)), termSafe(a.PrimaryIP), termSafe(a.Playbook), a.EventCount, a.UniqueUsers,
			a.AttemptsPerHour, a.LastSeen.Format(time.RFC3339), actor.ConfidenceTier(a.Confidence))
	}
	w.Flush()
}

func cmdActor(st *store.Store, args []string) {
	if len(args) != 2 || args[0] != "show" {
		fatal(fmt.Errorf("usage: shardlure actor show <id|ip>"))
	}
	id := args[1]
	if !strings.Contains(id, ":") {
		if a, err := st.GetActorByPrimaryIP(id); err == nil {
			id = a.ID
		} else {
			id = "journal:" + id
		}
	}
	a, err := st.GetActor(id)
	if err != nil {
		fatal(err)
	}
	users, _ := st.ActorUsers(id)
	if err := writeActor(os.Stdout, a, users); err != nil {
		fatal(err)
	}
}

// writeActor prints an actor for `actor show`. Usernames, the SSH client
// string, notes and the actor ID are attacker bytes: the JSON is re-escaped
// by jsonTermSafe (still valid, lossless JSON) and the username list goes
// through termSafe, so neither can drive the operator's terminal.
func writeActor(w io.Writer, a *models.Actor, users []models.ActorUser) error {
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(w, jsonTermSafe(string(b)))
	fmt.Fprintln(w, "\nTop usernames:")
	for _, u := range users {
		fmt.Fprintf(w, "  %6d  %s\n", u.Count, termSafe(u.Username))
	}
	return nil
}

func cmdStatus(st *store.Store) {
	ec, _ := st.EventCount()
	ac, _ := st.ActorCount()
	fmt.Printf("events: %d\nactors: %d\n", ec, ac)
}

func cmdIOC(st *store.Store) {
	actors, err := st.ListActors(50)
	if err != nil {
		fatal(err)
	}
	fmt.Println("# ShardLure IOC slice (all actors)")
	for _, a := range actors {
		fmt.Printf("%s  playbook=%s  events=%d  rate=%.0f/h  probe=%d\n",
			termSafe(a.PrimaryIP), termSafe(a.Playbook), a.EventCount, a.AttemptsPerHour, a.ProbeScore)
	}
}

func usage() { usageTo(os.Stderr) }

// usageTo writes the usage text to w. Split from usage() so a test can assert
// that every command the dispatcher accepts is actually documented — two
// shipped commands were missing from this text and were undiscoverable.
func usageTo(w io.Writer) {
	fmt.Fprintf(w, `ShardLure - attacker identity from SSH telemetry

Usage:
  shardlure ingest <journal|cowrie> <file> [--replace]
  shardlure actors [--limit=25]          (1..1000, 0 = all)
  shardlure actor show <id|ip>
  shardlure campaigns [--limit=50]       (1..1000)
  shardlure campaign show <id|name>
  shardlure scripts [--limit=50]         (1..1000)
  shardlure scripts --rebuild
  shardlure reclassify cowrie [--dry-run]
  shardlure dashboard
  shardlure intel-yield [--end-exclusive YYYY-MM-DD]  (read-only JSON; seven complete UTC days)
  shardlure web [:8080] [--tailscale]
  shardlure live [:8080] [--cowrie=/path/cowrie.json] [--interval=5s] [--no-journal] [--tailscale]
	  shardlure canary-webhook [127.0.0.1:19092]  (opt-in canary receipt listener)
	  shardlure decoy-ai [127.0.0.1:19093]  (opt-in, canned inference replies)
  shardlure run
  shardlure status
  shardlure ioc
  shardlure -config CONFIG backup create --output NEW_BUNDLE [--include-file FILE] [--timeout 30m]
  shardlure backup verify --input BUNDLE [--timeout 30m]
  shardlure backup restore --input BUNDLE --to NEW_DATA_DIR [--dry-run] [--timeout 30m]
  shardlure share bazaar [--dry-run] [--limit N] [--sha SHA] [--since 240h] [--anonymous] [--status]
  shardlure share urlhaus [--dry-run] [--limit N] [--active-days 3] [--anonymous] [--status]
  shardlure share threatfox [--dry-run] [--limit N] [--active-days 3] [--status]
  shardlure report abuseipdb [--dry-run] [--limit N] [--min-probe 60] [--status]

Config: -config PATH, or $SHARDLURE_CONFIG, else ~/.local/share/shardlure/shardlure.yaml,
        falling back to /etc/shardlure/shardlure.yaml or /var/lib/shardlure/shardlure.yaml
        when the invoking user has no config of their own.
`)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}

// printTailscaleURL prints the dashboard's Tailscale URL for --tailscale.
// Shared by the web and live subcommands (previously duplicated verbatim).
func printTailscaleURL(addr string) {
	ip := tailscaleIPv4()
	if ip == "" {
		fmt.Println("tailscale ip not found on this host (interface tailscale0 missing)")
		return
	}
	if p := addrPort(addr); p > 0 {
		fmt.Printf("tailscale url: http://%s:%d\n", ip, p)
	} else {
		fmt.Printf("tailscale url: http://%s%s (could not parse port from %q)\n", ip, addr, addr)
	}
}

func tailscaleIPv4() string {
	ifi, err := net.InterfaceByName("tailscale0")
	if err != nil {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		ip = ip.To4()
		if ip != nil {
			return ip.String()
		}
	}
	return ""
}

func tailscaleBindAddress(addr, ipText string) (string, error) {
	ip := net.ParseIP(ipText)
	_, tailnet, _ := net.ParseCIDR("100.64.0.0/10")
	port := addrPort(addr)
	if ip == nil || !tailnet.Contains(ip) || port <= 0 {
		return "", fmt.Errorf("--tailscale requires an available tailscale0 IPv4 address and valid listen port")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

// addrPort extracts a TCP port from any listen address that
// net.Listen("tcp", addr) would accept: ":8080", "0.0.0.0:8080",
// "[::1]:8080", "host:8080". On malformed or zero-port input it
// returns 0 so callers can detect the failure (we don't fall back
// to a default because there's no honest default for "I don't know
// what port you bound to").
func addrPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0
	}
	// Bare ":N" form - net.SplitHostPort accepts this with empty host. Only the
	// port matters here; the host is intentionally discarded.
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Fall back to a permissive parse: if the whole input is a
		// number, treat it as a port. Keeps `--addr=8080` working
		// even though it's not a valid listen address.
		if p, perr := strconv.Atoi(addr); perr == nil && p > 0 && p <= 65535 {
			return p
		}
		return 0
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}
