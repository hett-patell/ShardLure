// Passive observations of managed IPv4 Cowrie listeners. This code never dials
// an endpoint, reads a session, runs ss/lsof, or changes privileges or services.
package hostsvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/safefile"
)

// ListenerTarget contains local installation settings, not observations from
// sessions. Admin and Dashboard are exclusion fences, not candidate ports.
type ListenerTarget struct {
	Unit, Home, Log           string
	Primary, Admin, Dashboard int
}

type BindState string

const (
	BindUnknown    BindState = "unknown"
	BindUnbound    BindState = "unbound"
	BindUnverified BindState = "bound_unverified"
	BindVerified   BindState = "bound_verified"
)

type ListenerObservation struct {
	Port       int
	State      BindState
	Generation string
}

type managedListenerPlan struct {
	ends       []netip.AddrPort
	pid        int
	invocation string
}

const listenerKeys = "Id,LoadState,ActiveState,SubState,NeedDaemonReload,User,WorkingDirectory,Environment,EnvironmentFiles,PassEnvironment,UnsetEnvironment,RootDirectory,RootImage,MainPID,InvocationID"

// A small, bounded local control-plane response. Never log unit environment
// assignments (which may contain unrelated secrets), stdout, or stderr.
type boundedUnitOutput struct{ buf bytes.Buffer }

func (b *boundedUnitOutput) Write(p []byte) (int, error) {
	if len(p) > 65536-b.buf.Len() {
		return 0, io.ErrShortBuffer
	}
	return b.buf.Write(p)
}
func showListenerUnit(ctx context.Context, unit string) []byte {
	// Set WaitDelay as well: a wedged descendant can hold the stdout pipe.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "show", "--all", "--property="+listenerKeys, "--", unit)
	cmd.WaitDelay = systemctlWaitDelay
	var output boundedUnitOutput
	cmd.Stdout = &output
	if cmd.Run() != nil {
		return nil
	}
	return output.buf.Bytes()
}

func ObserveCowrieListeners(ctx context.Context, t ListenerTarget) []ListenerObservation {
	if runtime.GOOS != "linux" {
		return nil
	}
	return sampleListeners(ctx, t, showListenerUnit, "/proc", "/etc/cowrie/cowrie.cfg")
}

func sampleListeners(ctx context.Context, t ListenerTarget, show func(context.Context, string) []byte, proc, globalConfig string) []ListenerObservation {
	// Deliberately support only the two ShardLure installers, not all valid
	// Cowrie deployments. Runtime overrides pointing to mirror logs are not
	// evidence from this instance. Privilege is never gained to fill gaps.
	if t.Unit != "cowrie" && t.Unit != "cowrie.service" || !filepath.IsAbs(t.Home) || filepath.Clean(t.Home) != t.Home ||
		t.Log != filepath.Join(t.Home, "var", "log", "cowrie", "cowrie.json") || ctx.Err() != nil {
		return nil
	}
	if _, err := os.Lstat(globalConfig); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	root, err := safefile.OpenRoot(t.Home)
	if err != nil {
		return nil
	}
	defer root.Close()
	if _, err := root.Stat("cowrie.cfg"); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	f, err := root.OpenRegular("etc/cowrie.cfg")
	if err != nil {
		return nil
	}
	defer f.Close()
	cfgInfo, err := f.Stat()
	if err != nil {
		return nil
	}
	cfg, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(cfg) > 1<<20 {
		return nil
	}
	before := listenerPlan(t, show(ctx, t.Unit), string(cfg))
	if len(before.ends) == 0 {
		return nil
	}
	out := make([]ListenerObservation, 0, len(before.ends))
	for _, end := range before.ends {
		out = append(out, ListenerObservation{Port: int(end.Port()), State: BindUnknown, Generation: "unavailable"})
	}
	if before.pid <= 0 || before.invocation == "" {
		return out
	}

	pidDir := filepath.Join(proc, strconv.Itoa(before.pid))
	file, err := os.Open(filepath.Join(pidDir, "net", "tcp"))
	if err != nil {
		return out
	}
	table, complete := readListenerTable(file, before.ends)
	file.Close()
	if !complete {
		return out
	}
	var owned map[string]bool
	var sameLog bool
	var logInfo fs.FileInfo
	if len(table) != 0 {
		logInfo, err = root.Stat("var/log/cowrie/cowrie.json")
		if err == nil && logInfo.Mode().IsRegular() {
			owned, sameLog = listenerFDs(ctx, pidDir, t.Log, logInfo, table)
		}
	}
	// Checking the invocation twice fences stops/restarts/PID reuse while the
	// table and descriptors were being read. A new listener inode gets a new
	// generation even within one invocation.
	after := listenerPlan(t, show(ctx, t.Unit), string(cfg))
	if ctx.Err() != nil || before.pid != after.pid || before.invocation != after.invocation || !slices.Equal(before.ends, after.ends) {
		return out
	}
	// Operators can change config or rotate the active log without systemd
	// changing its invocation ID. Do not silently attribute a different inode.
	cfgNow, err := root.Stat("etc/cowrie.cfg")
	if err != nil || !os.SameFile(cfgInfo, cfgNow) || cfgNow.Size() != cfgInfo.Size() || !cfgInfo.ModTime().Equal(cfgNow.ModTime()) {
		return out
	}
	if sameLog {
		logNow, err := root.Stat("var/log/cowrie/cowrie.json")
		sameLog = err == nil && os.SameFile(logInfo, logNow)
	}
	for i, end := range before.ends {
		state, inode := endpointState(end, table, complete, owned, sameLog)
		digest := sha256.Sum256([]byte(before.invocation + " " + end.String() + " " + inode))
		out[i].State = state
		out[i].Generation = hex.EncodeToString(digest[:16])
	}
	return out
}

func listenerPlan(t ListenerTarget, body []byte, cfg string) managedListenerPlan {
	none := managedListenerPlan{}
	if len(body) == 0 || len(body) > 65536 {
		return none
	}
	props := make(map[string]string)
	for line := range strings.Lines(string(body)) {
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if _, duplicate := props[key]; !ok || duplicate {
			return none
		}
		props[key] = value
	}
	for key := range strings.SplitSeq(listenerKeys, ",") {
		// systemctl show on systemd 255 omits an empty EnvironmentFiles
		// array even with --all. A reported file is still rejected below.
		if _, present := props[key]; !present && key != "EnvironmentFiles" {
			return none
		}
	}
	if props["Id"] != "cowrie.service" || props["LoadState"] != "loaded" || props["NeedDaemonReload"] != "no" || props["User"] != "cowrie" || props["WorkingDirectory"] != t.Home {
		return none
	}
	for _, key := range []string{"EnvironmentFiles", "PassEnvironment", "UnsetEnvironment", "RootDirectory", "RootImage"} {
		if props[key] != "" {
			return none
		}
	}
	// Only the explicit simple subset written by the installers: do not
	// evaluate interpolation, shell syntax, custom files or guessed defaults.
	base, ok := managedBaseEndpoint(cfg, t)
	if !ok {
		return none
	}
	ends, ok := managedEnvironmentEndpoints(props["Environment"], base, t)
	if !ok {
		return none
	}
	result := managedListenerPlan{ends: ends}
	if props["ActiveState"] != "active" || props["SubState"] != "running" {
		return result
	}
	pid, err := strconv.Atoi(props["MainPID"])
	id, hexErr := hex.DecodeString(props["InvocationID"])
	if err != nil || pid <= 0 || hexErr != nil || len(id) != 16 || bytes.Equal(id, make([]byte, 16)) {
		return result
	}
	result.pid = pid
	result.invocation = hex.EncodeToString(id)
	return result
}

func managedBaseEndpoint(cfg string, t ListenerTarget) (netip.AddrPort, bool) {
	var invalid netip.AddrPort
	values := make(map[string]string)
	sections := make(map[string]bool)
	section := ""
	for raw := range strings.Lines(cfg) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Both installers emit simple INI. Multiline, DEFAULT sections,
		// duplicate keys or unrecognized syntax are not reconciled here.
		if raw[0] == ' ' || raw[0] == '\t' {
			return invalid, false
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if section == "" || section == "DEFAULT" || sections[section] {
				return invalid, false
			}
			sections[section] = true
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return invalid, false
		}
		k = section + "." + strings.ToLower(strings.TrimSpace(k))
		if _, dup := values[k]; dup {
			return invalid, false
		}
		values[k] = strings.TrimSpace(v)
	}
	if v, ok := values["ssh.enabled"]; ok && !strings.EqualFold(v, "true") {
		return invalid, false
	}
	if v, ok := values["telnet.enabled"]; ok && !strings.EqualFold(v, "false") {
		return invalid, false
	}
	if !strings.EqualFold(values["output_jsonlog.enabled"], "true") || values["output_jsonlog.logfile"] != strings.ReplaceAll(t.Log, "$", "$$") {
		return invalid, false
	}
	e, ok := managedEndpoint(values["ssh.listen_endpoints"])
	if !ok || int(e.Port()) != t.Primary || int(e.Port()) == t.Admin || int(e.Port()) == t.Dashboard || t.Admin <= 0 || t.Admin > 65535 || t.Dashboard <= 0 || t.Dashboard > 65535 || t.Admin == t.Dashboard {
		return invalid, false
	}
	return e, true
}

func managedEndpoint(s string) (netip.AddrPort, bool) {
	raw, ok := strings.CutPrefix(s, "tcp:")
	p, host, sep := strings.Cut(raw, ":interface=")
	port, err := strconv.ParseUint(p, 10, 16)
	if !ok || !sep || err != nil || port == 0 || strconv.FormatUint(port, 10) != p || (host != "0.0.0.0" && host != "127.0.0.1") {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(netip.MustParseAddr(host), uint16(port)), true
}

func managedEnvironmentEndpoints(env string, base netip.AddrPort, t ListenerTarget) ([]netip.AddrPort, bool) {
	var rawEnds []string
	var found, continuation bool
	for raw := bytes.TrimSpace([]byte(env)); len(raw) > 0; {
		match := unitEnvField.FindSubmatchIndex(raw)
		if match == nil {
			return nil, false
		}
		field := string(raw[match[2]:match[3]])
		raw = raw[match[1]:]
		quoted := field[0] == '"'
		if quoted {
			field = field[1 : len(field)-1]
		}
		if continuation && !quoted && strings.HasPrefix(field, "tcp:") {
			// Older systemctl versions displayed subsequent endpoint words
			// without a quote around the whole assignment.
			rawEnds = append(rawEnds, field)
			if len(rawEnds) > 9 {
				return nil, false
			}
			continue
		}
		continuation = false
		key, val, ok := strings.Cut(field, "=")
		if !ok || !validEnvKey(key) {
			return nil, false
		}
		if key != "COWRIE_SSH_LISTEN_ENDPOINTS" {
			if strings.HasPrefix(key, "COWRIE_") {
				return nil, false
			}
			continue
		}
		if found {
			return nil, false
		}
		found, continuation = true, !quoted
		rawEnds = strings.Fields(val)
		if len(rawEnds) == 0 || len(rawEnds) > 9 {
			return nil, false
		}
	}
	if !found {
		return []netip.AddrPort{base}, true
	}
	seen := make(map[uint16]bool)
	ends := make([]netip.AddrPort, 0, len(rawEnds))
	for i, raw := range rawEnds {
		e, ok := managedEndpoint(raw)
		if !ok || e.Addr() != base.Addr() || seen[e.Port()] || int(e.Port()) == t.Admin || int(e.Port()) == t.Dashboard ||
			(i == 0 && e != base) || (i > 0 && e.Port() < 1024) {
			return nil, false
		}
		seen[e.Port()] = true
		ends = append(ends, e)
	}
	return ends, true
}

func validEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i, c := range key {
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
