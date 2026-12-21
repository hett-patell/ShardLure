package hostsvc

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func managedTestTarget(t *testing.T) (ListenerTarget, string) {
	t.Helper()
	home := t.TempDir()
	target := ListenerTarget{Unit: "cowrie", Home: home, Log: filepath.Join(home, "var/log/cowrie/cowrie.json"), Primary: 22, Admin: 2222, Dashboard: 8080}
	if err := os.MkdirAll(filepath.Join(home, "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(target.Log), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target.Log, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := "[ssh]\nlisten_endpoints = tcp:22:interface=0.0.0.0\n[output_jsonlog]\nenabled = true\nlogfile = " + target.Log + "\n"
	if err := os.WriteFile(filepath.Join(home, "etc/cowrie.cfg"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	return target, cfg
}

func unitFixture(t ListenerTarget) string {
	return "Id=cowrie.service\nLoadState=loaded\nActiveState=active\nSubState=running\nNeedDaemonReload=no\nUser=cowrie\nWorkingDirectory=" + t.Home + "\nEnvironment=TZ=UTC\nEnvironmentFiles=\nPassEnvironment=\nUnsetEnvironment=\nRootDirectory=\nRootImage=\nMainPID=" + strconv.Itoa(os.Getpid()) + "\nInvocationID=130bc9835e854a2081965be7fd3ad665\n"
}

func TestManagedListenerPlan(t *testing.T) {
	target, cfg := managedTestTarget(t)
	base := unitFixture(target)
	for _, tc := range []struct {
		name, replace, with string
		count               int
	}{
		{"stock", "ZZ", "", 1},
		{"managed extras", "TZ=UTC", `TZ=UTC "COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 tcp:2022:interface=0.0.0.0"`, 2},
		{"legacy continuation", "TZ=UTC", "TZ=UTC COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 tcp:2022:interface=0.0.0.0", 2},
		{"malformed continuation", "TZ=UTC", "COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 udp:3312:interface=0.0.0.0", 0},
		{"admin is never a sensor", "TZ=UTC", `"COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 tcp:2222:interface=0.0.0.0"`, 0},
		{"override ambiguity", "TZ=UTC", `COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=127.0.0.1`, 0},
		{"other service", "User=cowrie", "User=sshd", 0},
		{"wrong working directory", "WorkingDirectory=" + target.Home, "WorkingDirectory=/elsewhere", 0},
		{"uncertain precedence", "EnvironmentFiles=", "EnvironmentFiles=/etc/extra", 0},
		{"systemd omits empty environment files", "EnvironmentFiles=\n", "", 1},
		{"missing required property", "NeedDaemonReload=no\n", "", 0},
		{"disabled by override", "TZ=UTC", "TZ=UTC COWRIE_SSH_ENABLED=false", 0},
		{"wrong log", "TZ=UTC", "TZ=UTC COWRIE_OUTPUT_JSONLOG_LOGFILE=other", 0},
		{"reloading", "NeedDaemonReload=no", "NeedDaemonReload=yes", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := listenerPlan(target, []byte(strings.Replace(base, tc.replace, tc.with, 1)), cfg)
			if len(p.ends) != tc.count {
				t.Errorf("got %d endpoints, want %d", len(p.ends), tc.count)
			}
		})
	}
	for _, bad := range []string{strings.Replace(cfg, "tcp:22", "tcp:23", 1), cfg + "[ssh]\nlisten_endpoints=tcp:22:interface=127.0.0.1\n", strings.Replace(cfg, "[ssh]", "[telnet]\nenabled=true\n[ssh]", 1), strings.Replace(cfg, target.Log, "/other/file", 1), strings.Replace(cfg, "[ssh]", "[ssh]\nenabled=false", 1)} {
		if len(listenerPlan(target, []byte(base), bad).ends) != 0 {
			t.Fatal("unmanaged config accepted")
		}
	}
}

func TestKernelListenerEvidence(t *testing.T) {
	// The fixture uses arbitrary inode numbers. It never opens a socket.
	header := "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
	row := func(ip, port, st, ino string) string {
		return "0: " + ip + ":" + port + " 00000000:0000 " + st + " 00000000:00000000 00:00000000 00000000 1000 0 " + ino + "\n"
	}
	host := netip.MustParseAddr("127.0.0.1")
	end := netip.AddrPortFrom(host, 2022)
	addr := host.As4()
	native := fmt.Sprintf("%08X", binary.NativeEndian.Uint32(addr[:]))
	owned := map[string]bool{"81": true}
	for _, tc := range []struct {
		name, raw string
		log       bool
		state     BindState
	}{
		{"same socket and log", header + row(native, "07E6", "0A", "81"), true, BindVerified},
		{"other owner", header + row(native, "07E6", "0A", "99"), true, BindUnverified},
		{"log not held", header + row(native, "07E6", "0A", "81"), false, BindUnverified},
		{"wrong address", header + row("00000000", "07E6", "0A", "81"), true, BindUnbound},
		{"connection not listener", header + row(native, "07E6", "01", "81"), true, BindUnbound},
		{"duplicate binds", header + row(native, "07E6", "0A", "81") + row(native, "07E6", "0A", "99"), true, BindUnverified},
		{"partial table", header + row(native, "07E6", "0A", "81") + "truncated", true, BindUnknown},
		{"partial final inode", header + strings.TrimSuffix(row(native, "07E6", "0A", "81"), "1\n"), true, BindUnknown},
		{"missing table", "", true, BindUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table, ok := readListenerTable(strings.NewReader(tc.raw), []netip.AddrPort{end})
			state, _ := endpointState(end, table, ok, owned, tc.log)
			if state != tc.state {
				t.Fatalf("got %v; want %v", state, tc.state)
			}
		})
	}
}

func TestListenerSamplerUsesLocalSocketAndOpenInstalledLog(t *testing.T) {
	if _, err := os.Stat("/proc/self/net/tcp"); err != nil {
		t.Skip("requires Linux procfs")
	}
	target, _ := managedTestTarget(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target.Primary = ln.Addr().(*net.TCPAddr).Port
	cfg := fmt.Sprintf("[ssh]\nlisten_endpoints=tcp:%d:interface=127.0.0.1\n[output_jsonlog]\nenabled=true\nlogfile=%s\n", target.Primary, target.Log)
	if err := os.WriteFile(filepath.Join(target.Home, "etc/cowrie.cfg"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Open(target.Log)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	before := []byte(unitFixture(target))
	show := func(context.Context, string) []byte { return before }
	run := func() []ListenerObservation {
		return sampleListeners(t.Context(), target, show, "/proc", filepath.Join(target.Home, "absent-systemwide.cfg"))
	}
	got := run()
	if len(got) != 1 || got[0].State != BindVerified || got[0].Generation == "unavailable" {
		t.Fatalf("open descriptors not verified: %+v", got)
	}
	good := got[0].Generation
	calls := 0
	changed := func(context.Context, string) []byte {
		calls++
		if calls == 1 {
			return before
		}
		return []byte(strings.Replace(string(before), "130bc9835e854a2081965be7fd3ad665", "ffffffffffffffffffffffffffffffff", 1))
	}
	got = sampleListeners(t.Context(), target, changed, "/proc", filepath.Join(target.Home, "absent-systemwide.cfg"))
	if len(got) != 1 || got[0].State != BindUnknown {
		t.Fatalf("restart not fenced: %+v", got)
	}
	logFile.Close()
	got = run()
	if len(got) != 1 || got[0].State != BindUnverified {
		t.Fatalf("wrong source correlated: %+v", got)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	got = run()
	if len(got) != 1 || got[0].State != BindUnbound {
		t.Fatalf("missing exact bind: %+v", got)
	}
	if good == "unavailable" {
		t.Fatal("bad generation")
	}
	target.Log = filepath.Join(target.Home, "some-copy.json")
	if got = run(); len(got) != 0 {
		t.Fatalf("alternate log: %+v", got)
	}
}
