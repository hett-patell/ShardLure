package web

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/networkshard/shardlure/internal/observability"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
)

// geoCacheMaxEntries caps the IP→geo cache. The previous map was
// unbounded; on a long-running honeypot every distinct attacker IP
// ever rendered on the dashboard pinned an entry forever, even after
// its 24h expiry. A few thousand entries is plenty for the live
// "what's hot right now" use case and the eviction policy (oldest
// touched first) naturally prefers IPs the dashboard isn't currently
// showing. Override at startup with SHARDLURE_GEO_CACHE_MAX if you
// expect to display far more than this concurrently.
var geoCacheMaxEntries = func() int {
	if v := strings.TrimSpace(os.Getenv("SHARDLURE_GEO_CACHE_MAX")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return 4096
}()

type geoEntry struct {
	OK      bool
	Lat     float64
	Lon     float64
	Country string
	City    string
	CC      string
	Expiry  time.Time
	elem    *list.Element // back-pointer into geoResolver.lru
}

// Persisted results are tied to the local database generation. Otherwise a
// restart after an MMDB swap can keep showing the old locations for days.
type geoCacheRecord struct {
	OK      bool    `json:"ok"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Country string  `json:"country"`
	City    string  `json:"city"`
	CC      string  `json:"cc"`
	MMDB    uint    `json:"mmdb_build,omitempty"`
}

type geoResolver struct {
	monitor  *observability.Monitor
	mu       sync.Mutex
	cache    map[string]*geoEntry
	lru      *list.List // front = most recent insert/touch
	inflight map[string]bool
	http     *http.Client
	sem      chan struct{}
	cfg      geoConfig
	maxSize  int
	now      func() time.Time   // injectable for tests
	st       *store.Store       // persists geo lookups across restarts
	keys     *settings.Keystore // live source of geo flags + ip-api key

	// mmdb is the local, zero-egress tier tried before any HTTP lookup.
	// nil when the operator hasn't configured a database. See geo_mmdb.go.
	mmdb *mmdbResolver

	// lookupURLOverride replaces geoLookupURL in tests so the HTTP tier can be
	// pointed at an httptest server. nil in production.
	lookupURLOverride func(ip string) string
}

// isEnabled reports whether geolocation can be resolved at all, by ANY tier.
// Evaluated live (not frozen at construction) so toggling the geo flags from
// the Settings panel takes effect without a restart. It is a couple of cheap
// string compares, so calling it per lookup is fine.
//
// A configured MMDB satisfies this on its own: local lookups need no outbound
// HTTP, so an operator who ships a GeoLite2 file gets a populated globe with
// geo.http left off entirely (the zero-egress configuration).
func (g *geoResolver) isEnabled() bool {
	if g.mmdb.ready() {
		return true
	}
	return geoEnabled(g.cfg, g.keys)
}

// httpTierEnabled reports whether the outbound ip-api tier may be used. Split
// out from isEnabled so the MMDB tier can be live while HTTP stays disabled.
func (g *geoResolver) httpTierEnabled() bool {
	return geoEnabled(g.cfg, g.keys)
}

type geoConfig struct {
	Enabled      bool
	InsecureHTTP bool
	// MMDB is a filesystem path to a MaxMind GeoLite2/GeoIP2 City database.
	// Empty disables the local tier. Read once at startup (a live path change
	// would mean swapping an open mmap under concurrent readers), unlike the
	// keystore-backed flags above.
	MMDB string
}

// geoEnabled and its helpers read the geo flags + ip-api key through the
// keystore (DB value wins, else the SHARDLURE_* env fallback), so a change in
// the Settings panel is honoured live. keys is never nil in production
// (newGeoResolver always supplies one); a nil keys degrades to "disabled".
func geoEnabled(cfg geoConfig, keys *settings.Keystore) bool {
	if keys == nil {
		return false
	}
	switch strings.TrimSpace(keys.Get(settings.KeyGeoHTTP)) {
	case "1":
		return geoHTTPAllowed(cfg, keys)
	case "0":
		return false
	}
	return cfg.Enabled && geoHTTPAllowed(cfg, keys)
}

func geoHTTPAllowed(cfg geoConfig, keys *settings.Keystore) bool {
	if keys != nil {
		if strings.TrimSpace(keys.Get(settings.KeyIPAPI)) != "" {
			return true
		}
		if strings.TrimSpace(keys.Get(settings.KeyGeoInsecure)) == "1" {
			return true
		}
	}
	return cfg.InsecureHTTP
}

func geoLookupURL(ip string, cfg geoConfig, keys *settings.Keystore) string {
	var key, insecure string
	if keys != nil {
		key = strings.TrimSpace(keys.Get(settings.KeyIPAPI))
		insecure = strings.TrimSpace(keys.Get(settings.KeyGeoInsecure))
	}
	fields := "status,country,countryCode,city,lat,lon"
	// Escape the IP into the path. Callers already validate it looks like an
	// IP, but escaping is the correct defensive practice so a stray special
	// character can never break out of the path segment.
	esc := url.PathEscape(ip)
	if key != "" {
		return fmt.Sprintf("https://pro.ip-api.com/json/%s?key=%s&fields=%s", esc, url.QueryEscape(key), fields)
	}
	if insecure == "1" || cfg.InsecureHTTP {
		return fmt.Sprintf("http://ip-api.com/json/%s?fields=%s", esc, fields)
	}
	return ""
}

func newGeoResolver(cfg geoConfig, st *store.Store, keys *settings.Keystore) *geoResolver {
	if st != nil {
		_ = st.EnsureEnrichmentTable()
	}
	mmdb := openMMDB(cfg.MMDB)
	if mmdb != nil {
		if mmdb.err != "" {
			fmt.Printf("geo: mmdb %s unusable (%s); using HTTP tier only\n", cfg.MMDB, mmdb.err)
		} else {
			fmt.Printf("geo: mmdb %s loaded (local lookups, no outbound geo HTTP)\n", cfg.MMDB)
		}
	}
	return &geoResolver{
		mmdb:     mmdb,
		cache:    map[string]*geoEntry{},
		lru:      list.New(),
		inflight: map[string]bool{},
		http:     &http.Client{Timeout: 2500 * time.Millisecond},
		sem:      make(chan struct{}, 6),
		cfg:      cfg,
		maxSize:  geoCacheMaxEntries,
		now:      time.Now,
		st:       st,
		keys:     keys,
	}
}

// cached returns geolocation only if already resolved (never blocks
// on HTTP). Expired entries are reported as a miss; they are removed
// lazily on the next put() so the cache size obeys the LRU cap even
// if expiry sweeping never gets to them. A miss leaves a 30 s
// placeholder so repeated calls do not re-read the store.
func (g *geoResolver) cached(ip string) geoEntry {
	return g.resolved(ip, true)
}

// peek is cached without the miss placeholder. Use it for an IP the same
// request is about to hand to prefetch: prefetch treats a fresh entry of any
// kind as known, so cached's placeholder made it skip the IP on every poll and
// a source seen first as the latest connection never resolved at all.
func (g *geoResolver) peek(ip string) geoEntry {
	return g.resolved(ip, false)
}

// locate answers from the cache or, failing that, the local MMDB, and reports
// whether the answer was cached. An MMDB answer is neither cached nor
// persisted here: the caller hands uncached IPs to prefetch, which does both.
// A new source is placed on the poll that first sees it rather than the next
// one, and nothing here touches the network.
func (g *geoResolver) locate(ip string) (ent geoEntry, cached bool) {
	if ent = g.peek(ip); ent.OK {
		return ent, true
	}
	if g.isEnabled() && !isPrivateIP(ip) && g.mmdb.ready() {
		if local, ok := g.mmdb.lookup(ip, g.now()); ok {
			return local, false
		}
	}
	return geoEntry{}, false
}

func (g *geoResolver) resolved(ip string, holdMiss bool) geoEntry {
	if !g.isEnabled() || isPrivateIP(ip) {
		return geoEntry{}
	}
	g.mu.Lock()
	if v, ok := g.cache[ip]; ok && g.now().Before(v.Expiry) && (v.OK || holdMiss) {
		g.lru.MoveToFront(v.elem)
		g.mu.Unlock()
		return *v
	}
	g.mu.Unlock()

	if g.st != nil {
		if rec, found, _ := g.st.GetEnrichment(ip, "geo"); found && rec.Payload != "" {
			if g.now().Sub(rec.FetchedAt) < 7*24*time.Hour {
				var parsed geoCacheRecord
				if json.Unmarshal([]byte(rec.Payload), &parsed) == nil && parsed.OK && parsed.MMDB == g.mmdb.buildEpoch() {
					ent := geoEntry{
						OK: true, Lat: parsed.Lat, Lon: parsed.Lon,
						Country: parsed.Country, City: parsed.City, CC: parsed.CC,
						Expiry: rec.FetchedAt.Add(7 * 24 * time.Hour),
					}
					g.mu.Lock()
					g.putLocked(ip, ent)
					g.mu.Unlock()
					return ent
				}
			}
		}
	}
	if !holdMiss {
		return geoEntry{}
	}
	g.mu.Lock()
	if existing, ok := g.cache[ip]; !ok || !existing.OK {
		g.putLocked(ip, geoEntry{Expiry: g.now().Add(30 * time.Second)})
	}
	g.mu.Unlock()
	return geoEntry{}
}

// put inserts or updates the cache entry for ip, maintaining the
// LRU and evicting the oldest entry once the cap is reached. Caller
// must hold g.mu.
//
// The 4-step expiry sweep at the bottom is opportunistic — at most
// four expired entries are deleted per put() so a hot insert path
// doesn't pay for an unbounded sweep. The LRU cap is the firm
// upper bound on size; this is only here so a workload that
// constantly churns the same few IPs (re-fetched after expiry) still
// drops stale rows quickly.
func (g *geoResolver) putLocked(ip string, ent geoEntry) {
	if v, ok := g.cache[ip]; ok {
		ent.elem = v.elem
		g.cache[ip] = &ent
		g.lru.MoveToFront(ent.elem)
		return
	}
	ent.elem = g.lru.PushFront(ip)
	g.cache[ip] = &ent
	for g.lru.Len() > g.maxSize {
		e := g.lru.Back()
		if e == nil {
			break
		}
		evict := e.Value.(string)
		g.lru.Remove(e)
		delete(g.cache, evict)
	}
	// Opportunistic expiry sweep from the tail, capped at four
	// entries per call. We stop the moment we hit a still-valid
	// entry because the LRU order is by access time, not expiry,
	// and we don't want to walk the whole list.
	now := g.now()
	for i := 0; i < 4; i++ {
		e := g.lru.Back()
		if e == nil {
			return
		}
		key := e.Value.(string)
		v, ok := g.cache[key]
		if !ok {
			g.lru.Remove(e)
			continue
		}
		if now.Before(v.Expiry) {
			return
		}
		g.lru.Remove(e)
		delete(g.cache, key)
	}
}

// prefetch resolves geolocation for many IPs before building dashboard JSON.
func (g *geoResolver) prefetch(ips []string, budget time.Duration) {
	if !g.isEnabled() || budget <= 0 {
		return
	}
	seen := map[string]struct{}{}
	var need []string
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || isPrivateIP(ip) {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		g.mu.Lock()
		cached, ok := g.cache[ip]
		fresh := ok && g.now().Before(cached.Expiry)
		// Claim the IP for this prefetch under the same lock that read
		// the cache: if a concurrent prefetch (e.g. the dashboard poll
		// overlapping an actor-detail poll) already has it in flight,
		// skip it here rather than issuing a duplicate HTTP lookup.
		// fetch() clears the inflight mark on every exit path.
		claim := !fresh && !g.inflight[ip]
		if claim {
			g.inflight[ip] = true
		}
		g.mu.Unlock()
		if !claim {
			continue
		}
		need = append(need, ip)
	}
	if len(need) == 0 {
		return
	}
	// releaseClaims clears inflight marks for IPs we claimed above but will not
	// actually fetch (over the per-call cap, past the deadline, or skipped
	// because the HTTP tier is off). Without this they'd stay marked in-flight
	// forever and block future prefetches of those IPs.
	releaseClaims := func(ips []string) {
		if len(ips) == 0 {
			return
		}
		g.mu.Lock()
		for _, ip := range ips {
			delete(g.inflight, ip)
		}
		g.mu.Unlock()
	}
	// Tier 1 sweep: resolve everything the local database can answer, with NO
	// per-call cap and no budget check. This is the coverage fix — the 48-IP
	// cap and wall-clock budget below exist purely to bound OUTBOUND HTTP, and
	// applying them to memory-mapped reads is what left ~77% of attacker IPs
	// permanently unresolved. Only the leftovers continue to the HTTP tier.
	if g.mmdb.ready() {
		remaining := need[:0]
		for _, ip := range need {
			if ent, ok := g.mmdb.lookup(ip, g.now()); ok {
				g.mu.Lock()
				delete(g.inflight, ip)
				g.putLocked(ip, ent)
				g.mu.Unlock()
				g.persist(ip, ent)
				continue
			}
			remaining = append(remaining, ip)
		}
		need = remaining
		if len(need) == 0 {
			return
		}
		// MMDB-only deployment: don't fall through to the network. Release the
		// claims so a later poll can retry (e.g. after a database swap).
		if !g.httpTierEnabled() {
			releaseClaims(need)
			return
		}
	}
	if len(need) > 48 {
		releaseClaims(need[48:])
		need = need[:48]
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	var wg sync.WaitGroup
	for i, ip := range need {
		if ctx.Err() != nil {
			releaseClaims(need[i:])
			break
		}
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			g.fetch(ctx, ip)
		}(ip)
	}
	wg.Wait()
}

func (g *geoResolver) fetch(ctx context.Context, ip string) {
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		g.mu.Lock()
		delete(g.inflight, ip)
		g.mu.Unlock()
		return
	default:
		g.mu.Lock()
		delete(g.inflight, ip)
		g.mu.Unlock()
		return
	}
	defer func() { <-g.sem }()

	// Tier 1: local MMDB. No network, no quota, no third-party disclosure.
	// Checked here (not only in prefetch) so every path that can reach fetch
	// — including a single-IP actor-detail lookup — gets the local answer.
	if ent, ok := g.mmdb.lookup(ip, g.now()); ok {
		g.mu.Lock()
		delete(g.inflight, ip)
		g.putLocked(ip, ent)
		g.mu.Unlock()
		g.persist(ip, ent)
		return
	}

	// Tier 2: ip-api HTTP. Only if the operator has enabled it; an MMDB-only
	// deployment stops here rather than silently egressing.
	if !g.httpTierEnabled() {
		g.mu.Lock()
		delete(g.inflight, ip)
		// Negative-cache briefly so an MMDB gap (e.g. an IP the database
		// doesn't cover) doesn't re-lookup on every 5s poll.
		g.putLocked(ip, geoEntry{Expiry: g.now().Add(30 * time.Minute)})
		g.mu.Unlock()
		return
	}

	url := geoLookupURL(ip, g.cfg, g.keys)
	if g.lookupURLOverride != nil {
		url = g.lookupURLOverride(ip)
	}
	if url == "" {
		g.mu.Lock()
		delete(g.inflight, ip)
		g.mu.Unlock()
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		g.mu.Lock()
		delete(g.inflight, ip)
		g.mu.Unlock()
		return
	}
	ctx, trace := observability.TraceRequest(observability.WithMonitor(ctx, g.monitor), observability.IPAPI, observability.IPLookup)
	req = req.WithContext(ctx)
	outcome := observability.InvalidResponse
	var requestErr error
	defer func() {
		if requestErr != nil {
			trace.Finish(requestErr)
		} else {
			trace.Finish(nil, outcome)
		}
	}()
	observability.StartHTTP(ctx)
	resp, err := g.http.Do(req)
	observability.HTTPResult(ctx, resp, err)
	if err != nil {
		requestErr = err
		g.mu.Lock()
		delete(g.inflight, ip)
		if ctx.Err() == nil {
			g.putLocked(ip, geoEntry{Expiry: g.now().Add(30 * time.Minute)})
		}
		g.mu.Unlock()
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		requestErr = errors.New("geo request rejected")
	}

	var out struct {
		Status  string  `json:"status"`
		Country string  `json:"country"`
		City    string  `json:"city"`
		CC      string  `json:"countryCode"`
		Lat     float64 `json:"lat"`
		Lon     float64 `json:"lon"`
	}
	// Cap the response body: a misbehaving/hostile geo API shouldn't be able to
	// stream an unbounded body into the decoder. 64 KiB is far more than the
	// small JSON object ip-api returns.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		g.mu.Lock()
		delete(g.inflight, ip)
		g.putLocked(ip, geoEntry{Expiry: g.now().Add(30 * time.Minute)})
		g.mu.Unlock()
		return
	}

	ent := geoEntry{
		OK:      out.Status == "success",
		Lat:     out.Lat,
		Lon:     out.Lon,
		Country: out.Country,
		City:    out.City,
		CC:      out.CC,
	}
	if ent.OK {
		outcome = observability.Success
	} else {
		outcome = observability.Rejected
	}
	if ent.OK {
		ent.Expiry = g.now().Add(24 * time.Hour)
	} else {
		ent.Expiry = g.now().Add(60 * time.Second)
	}
	g.mu.Lock()
	delete(g.inflight, ip)
	g.putLocked(ip, ent)
	g.mu.Unlock()

	g.persist(ip, ent)
}

// persist writes a resolved entry to the enrichment cache so it survives a
// restart. Shared by both tiers; only successful lookups are stored, matching
// the enrich package's "never cache a failure" rule.
func (g *geoResolver) persist(ip string, ent geoEntry) {
	if !ent.OK || g.st == nil {
		return
	}
	payload, _ := json.Marshal(geoCacheRecord{
		OK: true, Lat: ent.Lat, Lon: ent.Lon, Country: ent.Country,
		City: ent.City, CC: ent.CC, MMDB: g.mmdb.buildEpoch(),
	})
	_ = g.st.PutEnrichment(ip, "geo", string(payload))
}

func isPrivateIP(s string) bool {
	ip := net.ParseIP(s)
	return ip == nil || ip.IsLoopback() || ip.IsPrivate()
}
