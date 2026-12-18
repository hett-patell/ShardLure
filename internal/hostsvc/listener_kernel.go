package hostsvc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Use PID/net/tcp, not the collector's /proc/net/tcp: the processes can
// occupy different network namespaces. Only socket inodes for the requested
// exact IPv4 endpoints are materialized, never remote IPs or sessions.
func readListenerTable(r io.Reader, endpoints []netip.AddrPort) (map[netip.AddrPort]string, bool) {
	const capBytes = 2 << 20
	limited := &io.LimitedReader{R: r, N: capBytes + 1}
	scan := bufio.NewScanner(limited)
	scan.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, nil
	})
	if !scan.Scan() {
		return nil, false
	}
	header := strings.Fields(scan.Text())
	if len(header) < 12 || header[0] != "sl" || header[1] != "local_address" || header[2] != "rem_address" || header[3] != "st" || header[11] != "inode" {
		return nil, false
	}
	wanted := make(map[netip.AddrPort]bool, len(endpoints))
	for _, e := range endpoints {
		wanted[e] = true
	}
	table := make(map[netip.AddrPort]string)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) < 10 || len(fields[3]) != 2 {
			return nil, false
		}
		state, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			return nil, false
		}
		if state != 0x0a {
			continue
		} // TCP_LISTEN only
		a, p, found := strings.Cut(fields[1], ":")
		if !found || len(a) != 8 || len(p) != 4 {
			return nil, false
		}
		addr, e1 := strconv.ParseUint(a, 16, 32)
		port, e2 := strconv.ParseUint(p, 16, 16)
		ino, e3 := strconv.ParseUint(fields[9], 10, 64)
		if e1 != nil || e2 != nil || port == 0 || e3 != nil {
			return nil, false
		}
		var raw [4]byte
		binary.NativeEndian.PutUint32(raw[:], uint32(addr))
		end := netip.AddrPortFrom(netip.AddrFrom4(raw), uint16(port))
		if !wanted[end] {
			continue
		}
		if _, dup := table[end]; dup || ino == 0 {
			// REUSEPORT can put unrelated sockets on the very same endpoint.
			table[end] = ""
		} else {
			table[end] = strconv.FormatUint(ino, 10)
		}
	}
	if scan.Err() != nil || limited.N == 0 {
		return nil, false
	}
	return table, true
}

func endpointState(end netip.AddrPort, table map[netip.AddrPort]string, complete bool, owned map[string]bool, sameLog bool) (BindState, string) {
	if !complete {
		return BindUnknown, ""
	}
	ino, found := table[end]
	if !found {
		return BindUnbound, ""
	}
	// Cross-account fd-link reads may be denied even on a managed install.
	// UID equality, a matching PID string in a name, or an open port alone is
	// not ownership. An inaccessible fd directory never earns a denominator.
	if ino == "" || !owned[ino] || !sameLog {
		return BindUnverified, ""
	}
	return BindVerified, ino
}

func listenerFDs(ctx context.Context, pidDir, logPath string, logInfo fs.FileInfo, table map[netip.AddrPort]string) (map[string]bool, bool) {
	dir := filepath.Join(pidDir, "fd")
	f, err := os.Open(dir)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	// Refuse oversized FD snapshots instead of walking an unbounded process
	// table on a busy host. Only links, not contents, are inspected.
	fds, err := f.ReadDir(4097)
	if err != nil && err != io.EOF || len(fds) > 4096 {
		return nil, false
	}
	wanted := make(map[string]bool, len(table))
	for _, ino := range table {
		if ino != "" {
			wanted[ino] = true
		}
	}
	owned := make(map[string]bool)
	sameLog := false
	for _, entry := range fds {
		if ctx.Err() != nil {
			return nil, false
		}
		path := filepath.Join(dir, entry.Name())
		link, err := os.Readlink(path)
		if err != nil {
			continue
		}
		if raw, ok := strings.CutPrefix(link, "socket:["); ok {
			if ino, ok := strings.CutSuffix(raw, "]"); ok && wanted[ino] {
				owned[ino] = true
			}
		} else if link == logPath {
			info, err := os.Stat(path)
			if err == nil && os.SameFile(info, logInfo) {
				sameLog = true
			}
		}
	}
	return owned, sameLog
}
