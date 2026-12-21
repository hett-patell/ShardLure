// Package hostsvc reads uptime and configured listener metadata from systemd.
// It never starts, stops or reconfigures a unit. Cowrie's JSON log remains
// the only source of session activity.
package hostsvc

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// WaitDelay also bounds inherited stdout after systemctl is killed.
const systemctlWaitDelay = 250 * time.Millisecond

// StartedAt returns when a currently active systemd unit entered that state.
//
// Returns ok=false (no error) when the unit is inactive, unknown, or when the
// host has no systemd at all — callers treat that as "unknown", not a failure,
// because a missing systemctl is a normal condition on a dev laptop or in a
// container and must not degrade the dashboard.
func StartedAt(ctx context.Context, unit string) (t time.Time, ok bool) {
	unit = strings.TrimSpace(unit)
	if unit == "" {
		return time.Time{}, false
	}
	// Short timeout: this sits behind a cached dashboard endpoint, and a hung
	// systemctl must never stall the 5s poll path.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "systemctl", "show",
		"--property=ActiveState", "--property=ActiveEnterTimestamp", "--", unit)
	cmd.WaitDelay = systemctlWaitDelay
	cmd.Env = append(cmd.Environ(), "TZ=UTC")
	out, err := cmd.Output()
	if err != nil {
		return time.Time{}, false
	}
	return parseUnitStartedAt(string(out))
}

func parseUnitStartedAt(output string) (time.Time, bool) {
	var state, timestamp string
	for line := range strings.Lines(output) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ActiveState":
			state = v
		case "ActiveEnterTimestamp":
			timestamp = v
		}
	}
	if state != "active" {
		return time.Time{}, false
	}
	return parseActiveEnter(timestamp)
}

// parseActiveEnter parses systemd's ActiveEnterTimestamp value, e.g.
//
//	"Wed 2026-07-22 05:48:43 UTC"
//
// An empty value means the unit has never been active (systemd prints nothing),
// which is a legitimate "unknown" rather than a parse failure. Split out from
// StartedAt so the format handling is testable without a live systemd.
func parseActiveEnter(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, false
	}
	// systemd's default output carries a leading weekday and a trailing zone.
	// Try the documented layouts in order; tolerate a missing weekday.
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Uptime returns how long the unit has been continuously active.
func Uptime(ctx context.Context, unit string, now time.Time) (d time.Duration, ok bool) {
	t, ok := StartedAt(ctx, unit)
	if !ok {
		return 0, false
	}
	if d = now.Sub(t); d < 0 {
		// Clock skew between systemd's timestamp zone and ours; report unknown
		// rather than a negative uptime.
		return 0, false
	}
	return d, true
}
