package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/networkshard/shardlure/internal/netmatch"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Observability struct {
		MinFreeBytes int64 `yaml:"min_free_bytes"`
		// ListenerHealth is opt-in; only live ingesters on managed Linux
		// hosts sample local Cowrie binds. No network probes or elevation.
		ListenerHealth bool `yaml:"listener_health"`
	} `yaml:"observability"`
	DataDir string `yaml:"data_dir"`

	AdminIPs []string `yaml:"admin_ips"`

	SSH struct {
		AdminPort    int `yaml:"admin_port"`
		HoneypotPort int `yaml:"honeypot_port"`
	} `yaml:"ssh"`

	Dashboard struct {
		PublicOrigin   string   `yaml:"public_origin"`
		TrustedProxies []string `yaml:"trusted_proxies"`
		Port           int      `yaml:"port"`
		HomeLat        float64  `yaml:"home_lat"`
		HomeLon        float64  `yaml:"home_lon"`
		HomeCity       string   `yaml:"home_city"`
		HomeCountry    string   `yaml:"home_country"`
		HomeCC         string   `yaml:"home_cc"`
	} `yaml:"dashboard"`

	Journal struct {
		Unit string `yaml:"unit"`
	} `yaml:"journal"`

	Cowrie struct {
		Home    string `yaml:"home"`
		JSONLog string `yaml:"json_log"`
		// Unit names the sibling Cowrie service for read-only uptime, configured
		// listeners, and optional listener-health observations. It is never
		// started, stopped, or reconfigured. An empty name disables these reads.
		Unit string `yaml:"unit"`
	} `yaml:"cowrie"`

	// A single opt-in defensive tripwire. Labels are local display text;
	// the provider token ID and separate receipt secret never enter YAML.
	Canary struct {
		Enabled bool   `yaml:"enabled"`
		Kind    string `yaml:"kind"` // omitted is the original HTTP token
		Sensor  string `yaml:"sensor"`
		Decoy   string `yaml:"decoy"`
	} `yaml:"canary"`

	DecoyAI struct {
		Enabled bool   `yaml:"enabled"`
		Sensor  string `yaml:"sensor"`
		Decoy   string `yaml:"decoy"`
	} `yaml:"decoy_ai"`

	Capture struct {
		Enabled         bool   `yaml:"enabled"`
		EvidenceDir     string `yaml:"evidence_dir"`
		QuarantineFetch bool   `yaml:"quarantine_fetch"`
		MaxBytes        int64  `yaml:"max_bytes"`
		TimeoutSec      int    `yaml:"timeout_sec"`
		// MinFreeBytes pauses capture writes while the evidence filesystem has
		// less free space than this; 0 disables the guard. Separate from
		// observability.min_free_bytes, which only gates readiness: an attacker
		// can make the honeypot download without bound, and on 2026-10-01 the
		// ARM root disk reached 100%.
		MinFreeBytes int64 `yaml:"min_free_bytes"`
		// Refetch re-fetches URLs that already served a payload on the
		// Phase C schedule (hourly for a day, every 6 h to day 7, never past
		// day 10), so a server that rotates its binary yields every build.
		// Needs enabled and quarantine_fetch too.
		Refetch bool `yaml:"refetch"`
		// HarvestScripts reads already-fetched text scripts (droppers, at most
		// 1 MiB, never executed) and queues the URLs inside them as new
		// quarantine fetches: up to 32 per script, depth at most 2, at most 32
		// a day per host. Needs enabled and quarantine_fetch too.
		HarvestScripts bool `yaml:"harvest_scripts"`
	} `yaml:"capture"`

	GeoIP struct {
		// MMDB is a path to a MaxMind GeoLite2/GeoIP2 City database. When set,
		// geolocation resolves locally — no quota, no third-party disclosure of
		// attacker IPs, and it works air-gapped. It is tier 1; the ip-api.com
		// HTTP path below is only consulted for IPs the database can't answer
		// (and only when enabled), so an MMDB-only setup does zero geo egress.
		//
		// GeoLite2 requires a free MaxMind account; download GeoLite2-City.mmdb
		// and point this at it. Overridable with SHARDLURE_GEO_MMDB.
		MMDB         string `yaml:"mmdb"`
		Enabled      bool   `yaml:"enabled"`
		InsecureHTTP bool   `yaml:"insecure_http"`
	} `yaml:"geoip"`

	// RetentionDays controls how long events, enrichment cache entries,
	// artifacts, and TTY transcripts are kept before they are pruned.
	// Set to 0 to disable periodic purging (not recommended for production
	// honeypots). Defaults to 90 days.
	RetentionDays int `yaml:"retention_days"`

	// Intel groups outbound threat-intel sharing destinations. Each
	// destination is opt-in; an empty api_key disables it. Currently
	// only MalwareBazaar (abuse.ch) is wired up.
	Intel struct {
		Bazaar struct {
			// APIKey is the abuse.ch Auth-Key obtained from
			// https://auth.abuse.ch/. Required.
			APIKey string `yaml:"api_key"`
			// Endpoint overrides the upload URL. Defaults to
			// https://mb-api.abuse.ch/api/v1/. Useful for tests.
			Endpoint string `yaml:"endpoint"`
			// Tags are appended to every uploaded sample's tag
			// list (in addition to the per-sample auto-tags).
			// Recommended: ["shardlure", "honeypot"].
			Tags []string `yaml:"tags"`
			// MaxBytes is the upper file-size limit for a single
			// upload. Files larger than this are skipped. Defaults
			// to 32 MiB (MalwareBazaar enforces its own cap server
			// side; this is a client-side safety rail).
			MaxBytes int64 `yaml:"max_bytes"`
			// FreshnessDays bounds how recently the artifact must
			// have been captured. Values 1..10 may only tighten the
			// hard 10-day policy; 0 uses the default of 10.
			FreshnessDays int `yaml:"freshness_days"`
		} `yaml:"bazaar"`
		URLhaus struct {
			// APIKey is the abuse.ch Auth-Key. abuse.ch issues ONE key per
			// account covering both MalwareBazaar and URLhaus, so leaving this
			// empty falls back to intel.bazaar.api_key rather than forcing the
			// operator to paste the same secret twice.
			APIKey string `yaml:"api_key"`
			// Endpoint overrides the submission URL. Defaults to
			// https://urlhaus.abuse.ch/api/. Useful for tests.
			Endpoint string `yaml:"endpoint"`
			// Tags are attached to every submitted URL. URLhaus only permits
			// [A-Za-z0-9.- ]; anything else is stripped before submission.
			Tags []string `yaml:"tags"`
			// ActiveDays bounds how long after our last successful fetch a URL
			// is still considered "actively serving". URLhaus does not want
			// dead URLs. Values 1..3 may only tighten the default of 3.
			ActiveDays int `yaml:"active_days"`
			// Anonymous hides the abuse.ch handle on the public record.
			// abuse.ch still attributes the submission internally.
			Anonymous bool `yaml:"anonymous"`
		} `yaml:"urlhaus"`
		AbuseIPDB struct {
			// ReportEnabled is the master opt-in for outbound reporting of
			// confirmed brute-forcers to AbuseIPDB. Reporting stays OFF unless
			// this is true AND SHARDLURE_ABUSEIPDB_KEY is set (the API key is
			// an env secret, reused from the enrichment /check path — never a
			// config field). Enrichment /check reads are unaffected by this.
			ReportEnabled bool `yaml:"report_enabled"`
			// Endpoint overrides the report URL. Defaults to
			// https://api.abuseipdb.com/api/v2/report. Useful for tests.
			Endpoint string `yaml:"endpoint"`
			// Categories are the AbuseIPDB category IDs attached to every
			// report. Defaults to [18, 22] (18=Brute-Force, 22=SSH). See
			// https://www.abuseipdb.com/categories.
			Categories []int `yaml:"categories"`
			// MinProbeScore is the actor ProbeScore floor to report (0-100).
			// Defaults to 60 — only high-confidence brute-forcers.
			MinProbeScore int `yaml:"min_probe_score"`
			// RewindowHours is how long a reported IP is suppressed before it
			// may be reported again (AbuseIPDB permits re-reporting after 15
			// min; we default to 24h to stay well within fair use).
			RewindowHours int `yaml:"rewindow_hours"`
			// Comment is an operator-supplied suffix appended to the generated
			// report comment. The generated comment carries NOTHING that
			// identifies the honeypot host or session.
			Comment string `yaml:"comment"`
		} `yaml:"abuseipdb"`
	} `yaml:"intel"`
}

// fallbackDataDir is used when the user has no resolvable HOME (e.g. running
// under a service account without HOME set). Without this guard, Default()
// produced "/.local/share/shardlure" because os.UserHomeDir returned "" and
// the empty string silently joined to "/".
const fallbackDataDir = "/var/lib/shardlure"

// defaultSystemConfigPaths lists the locations a system-wide install writes its
// config to, in preference order. Consulted ONLY when the invoking user has no
// config of their own (see resolveConfigPath).
func defaultSystemConfigPaths() []string {
	return []string{
		"/etc/shardlure/shardlure.yaml",
		filepath.Join(fallbackDataDir, "shardlure.yaml"),
	}
}

// systemConfigPaths is a var, not a const list, so tests can point it at a
// temp dir instead of depending on whatever is installed on the build machine.
var systemConfigPaths = defaultSystemConfigPaths()

// resolveConfigPath picks the config file to read when the caller gave no
// explicit path (no -config flag, no SHARDLURE_CONFIG).
//
// The user's own config always wins. Falling back to the system config matters
// because the systemd unit passes SHARDLURE_CONFIG but an operator shell does
// not: `sudo shardlure share bazaar` on a deployed box used to resolve to
// ~/.local/share/shardlure, quietly open an empty database beside the real one
// in /var/lib/shardlure, and report "no candidates" — indistinguishable from a
// broken feature. Preferring an installed system config makes the CLI and the
// daemon agree by default.
//
// An unreadable or non-regular candidate is skipped rather than fatal: a
// non-root user must still get a working CLI when the system config is
// root-only.
func resolveConfigPath() string {
	def := DefaultConfigPath()
	if isReadableFile(def) {
		return def
	}
	for _, p := range systemConfigPaths {
		if isReadableFile(p) {
			return p
		}
	}
	return def
}

func isReadableFile(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func userDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return fallbackDataDir
	}
	return filepath.Join(home, ".local", "share", "shardlure")
}

func Default() Config {
	dir := userDataDir()
	c := Config{DataDir: dir}
	c.Observability.MinFreeBytes = 268435456
	c.AdminIPs = []string{}
	c.Journal.Unit = "ssh"
	c.SSH.AdminPort = 2222
	c.SSH.HoneypotPort = 22
	c.Dashboard.Port = 8080
	c.Dashboard.HomeLat = 19.0760
	c.Dashboard.HomeLon = 72.8777
	c.Dashboard.HomeCity = "Mumbai"
	c.Dashboard.HomeCountry = "India"
	c.Dashboard.HomeCC = "IN"
	c.Cowrie.Home = filepath.Join(dir, "cowrie")
	c.Cowrie.Unit = "cowrie"
	c.Cowrie.JSONLog = filepath.Join(dir, "cowrie", "var", "log", "cowrie", "cowrie.json")
	c.Capture.Enabled = true
	c.Capture.QuarantineFetch = true
	c.Capture.MaxBytes = 50 << 20
	c.Capture.MinFreeBytes = 2 << 30
	c.Capture.Refetch = true
	c.Capture.HarvestScripts = true
	c.Capture.TimeoutSec = 45
	c.RetentionDays = 90
	c.Intel.Bazaar.Endpoint = "https://mb-api.abuse.ch/api/v1/"
	c.Intel.Bazaar.Tags = []string{"shardlure", "honeypot"}
	c.Intel.Bazaar.MaxBytes = 32 << 20
	c.Intel.Bazaar.FreshnessDays = 10
	c.Intel.URLhaus.Endpoint = "https://urlhaus.abuse.ch/api/"
	c.Intel.URLhaus.Tags = []string{"shardlure", "honeypot"}
	c.Intel.URLhaus.ActiveDays = 3
	c.Intel.AbuseIPDB.ReportEnabled = false
	c.Intel.AbuseIPDB.Endpoint = "https://api.abuseipdb.com/api/v2/report"
	c.Intel.AbuseIPDB.Categories = []int{18, 22} // 18=Brute-Force, 22=SSH
	c.Intel.AbuseIPDB.MinProbeScore = 60
	c.Intel.AbuseIPDB.RewindowHours = 24
	return c
}

// applyEnvOverrides lets a few deployment-shaped settings come from the
// environment. Deliberately narrow: API keys and UI knobs belong in the
// settings keystore (which already has a SHARDLURE_* fallback and can be
// changed live), so this covers only values needed BEFORE the store is open —
// currently the GeoIP database path, which is read once at startup because it
// backs an open mmap that can't be swapped under concurrent readers.
//
// Applied on every Load path, including the "no config file" early return, so
// an env-only deployment (systemd/docker with no shardlure.yaml) still works.
func applyEnvOverrides(c *Config) {
	if v := strings.TrimSpace(os.Getenv("SHARDLURE_GEO_MMDB")); v != "" {
		c.GeoIP.MMDB = v
	}
}

// ResolvePath chooses the existing deployment configuration without opening a
// store. Recovery creation still rejects a missing resolved file explicitly.
func ResolvePath(path string) string {
	if path == "" {
		return resolveConfigPath()
	}
	return path
}

func Load(path string) (Config, error) {
	c := Default()
	path = ResolvePath(path)
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			applyEnvOverrides(&c)
			return c, nil
		}
		return c, err
	}
	return Parse(b)
}

// Parse applies the same configuration semantics to already-protected bytes.
// Recovery tooling can preserve exactly the configuration it interpreted,
// without reopening a replaceable source path or creating a default store.
func Parse(b []byte) (Config, error) {
	c := Default()
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, err
	}
	applyEnvOverrides(&c)
	if c.DataDir == "" {
		c.DataDir = Default().DataDir
	}
	if c.Cowrie.JSONLog == "" {
		c.Cowrie.JSONLog = filepath.Join(c.DataDir, "cowrie", "var", "log", "cowrie", "cowrie.json")
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

// Validate rejects nonsensical config values that would otherwise fail far
// from their cause (e.g. a negative port surfaces as an opaque bind error, a
// negative retention silently never purges). It is intentionally lenient about
// zero values that have defined meaning (Port 0 = pick default later, Retention
// 0 = purging disabled by design).
func (c Config) Validate() error {
	if _, err := netmatch.NewOriginPolicy(c.Dashboard.PublicOrigin, c.Dashboard.TrustedProxies); err != nil {
		return err
	}
	if c.Observability.MinFreeBytes < 0 {
		return fmt.Errorf("config: observability.min_free_bytes must be nonnegative")
	}
	checkPort := func(name string, p int) error {
		if p < 0 || p > 65535 {
			return fmt.Errorf("config: %s must be in 0-65535, got %d", name, p)
		}
		return nil
	}
	if err := checkPort("ssh.admin_port", c.SSH.AdminPort); err != nil {
		return err
	}
	if err := checkPort("ssh.honeypot_port", c.SSH.HoneypotPort); err != nil {
		return err
	}
	if err := checkPort("dashboard.port", c.Dashboard.Port); err != nil {
		return err
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return fmt.Errorf("config: data_dir must not be empty")
	}
	if c.RetentionDays < 0 {
		return fmt.Errorf("config: retention_days must be >= 0, got %d", c.RetentionDays)
	}
	if c.Capture.MaxBytes < 0 {
		return fmt.Errorf("config: capture.max_bytes must be >= 0, got %d", c.Capture.MaxBytes)
	}
	if c.Capture.MinFreeBytes < 0 {
		return fmt.Errorf("config: capture.min_free_bytes must be >= 0, got %d", c.Capture.MinFreeBytes)
	}
	if c.Capture.TimeoutSec < 0 {
		return fmt.Errorf("config: capture.timeout_sec must be >= 0, got %d", c.Capture.TimeoutSec)
	}
	if c.Intel.Bazaar.MaxBytes < 0 {
		return fmt.Errorf("config: intel.bazaar.max_bytes must be >= 0, got %d", c.Intel.Bazaar.MaxBytes)
	}
	if c.Intel.Bazaar.FreshnessDays < 0 || c.Intel.Bazaar.FreshnessDays > 10 {
		return fmt.Errorf("config: intel.bazaar.freshness_days must be in 0-10, got %d", c.Intel.Bazaar.FreshnessDays)
	}
	if c.Intel.AbuseIPDB.MinProbeScore < 0 || c.Intel.AbuseIPDB.MinProbeScore > 100 {
		return fmt.Errorf("config: intel.abuseipdb.min_probe_score must be in 0-100, got %d", c.Intel.AbuseIPDB.MinProbeScore)
	}
	if c.Intel.AbuseIPDB.RewindowHours < 0 {
		return fmt.Errorf("config: intel.abuseipdb.rewindow_hours must be >= 0, got %d", c.Intel.AbuseIPDB.RewindowHours)
	}
	return nil
}

func DefaultConfigPath() string {
	return filepath.Join(userDataDir(), "shardlure.yaml")
}

func (c Config) DBPath() string {
	return filepath.Join(c.DataDir, "shardlure.db")
}

func (c Config) CaptureEvidenceDir() string {
	if c.Capture.EvidenceDir != "" {
		return c.Capture.EvidenceDir
	}
	return filepath.Join(c.DataDir, "evidence")
}
