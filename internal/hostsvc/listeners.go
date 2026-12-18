package hostsvc

import (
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
func ConfiguredSSHPorts(ctx context.Context, unit string) []int {
	if unit == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--value", "--property=Environment", "--", unit).Output()
	if err != nil {
		return nil
	}
	return configuredSSHPorts(out)
}

// systemctl quotes assignments containing spaces. Only recognize the native
// tcp:PORT:interface=ADDRESS syntax written by scripts/cowrie_ports.py.
var sshEndpoints = regexp.MustCompile(`(?:^|\s)"?COWRIE_SSH_LISTEN_ENDPOINTS=(tcp:[^"\s]+(?: tcp:[^"\s]+)*)"?(?:\s|$)`)

func configuredSSHPorts(out []byte) []int {
	match := sshEndpoints.FindSubmatch(out)
	if match == nil {
		return nil
	}
	var ports []int
	for endpoint := range strings.FieldsSeq(string(match[1])) {
		number, host, _ := strings.Cut(strings.TrimPrefix(endpoint, "tcp:"), ":interface=")
		port, err := strconv.ParseUint(number, 10, 16)
		if err != nil || port == 0 || (host != "0.0.0.0" && host != "127.0.0.1") {
			return nil
		}
		ports = append(ports, int(port))
	}
	return ports
}
