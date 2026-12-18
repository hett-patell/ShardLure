package hostsvc

import (
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ConfiguredSSHPorts returns optional zero-count rows for cowrie-ports installs.
// This is configuration, not evidence that a socket is reachable. Never log or
// retain the rest of the unit's settings, or assume a port on unmanaged hosts.
func ConfiguredSSHPorts(ctx context.Context, unit string) ([]int, bool) {
	if unit == "" {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "show", "--value", "--property=Environment", "--", unit)
	cmd.WaitDelay = systemctlWaitDelay
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	ports := configuredSSHPorts(out)
	return ports, len(ports) != 0
}

// systemctl quotes whole assignments containing spaces. Match an actual
// assignment, not text nested in another variable or a valid-looking prefix
// of an unsupported listener list. Do not interpret shell expressions.
var unitEnvField = regexp.MustCompile(`^("(?:[^"\\]|\\.)*"|[^"\s]+)(?:\s+|$)`)

func configuredSSHPorts(out []byte) []int {
	const key = "COWRIE_SSH_LISTEN_ENDPOINTS="
	var endpoints []string
	var found, continuation bool
	for out = bytes.TrimSpace(out); len(out) != 0; {
		m := unitEnvField.FindSubmatchIndex(out)
		if m == nil {
			return nil
		}
		field := out[m[2]:m[3]]
		out = out[m[1]:]
		quoted := field[0] == '"'
		if quoted {
			field = field[1 : len(field)-1]
		}
		if bytes.HasPrefix(field, []byte(key)) {
			if found {
				return nil
			} // ambiguous repeated setting
			found, continuation = true, !quoted
			endpoints = strings.Fields(string(field[len(key):]))
			if len(endpoints) == 0 {
				return nil
			}
		} else if continuation && !quoted && bytes.HasPrefix(field, []byte("tcp:")) {
			// Also accept the historical unquoted tcp:PORT ... tcp:PORT form.
			endpoints = append(endpoints, string(field))
		} else {
			continuation = false
		}
	}
	var ports []int
	for _, endpoint := range endpoints {
		if !strings.HasPrefix(endpoint, "tcp:") {
			return nil
		}
		number, host, _ := strings.Cut(strings.TrimPrefix(endpoint, "tcp:"), ":interface=")
		port, err := strconv.ParseUint(number, 10, 16)
		if err != nil || port == 0 || (host != "0.0.0.0" && host != "127.0.0.1") {
			return nil
		}
		ports = append(ports, int(port))
	}
	return ports
}
