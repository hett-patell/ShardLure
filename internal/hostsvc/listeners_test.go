package hostsvc

import (
	"slices"
	"testing"
)

func TestConfiguredSSHPorts(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []int
	}{
		{`TZ=UTC "COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 tcp:2022:interface=0.0.0.0 tcp:8022:interface=0.0.0.0" OTHER=tcp:9999:interface=0.0.0.0`, []int{22, 2022, 8022}},
		{"COWRIE_SSH_LISTEN_ENDPOINTS=tcp:2223:interface=127.0.0.1 tcp:65535:interface=127.0.0.1\n", []int{2223, 65535}},
		{`COWRIE_TELNET_LISTEN_ENDPOINTS=tcp:23:interface=0.0.0.0`, nil},
		{`COWRIE_SSH_LISTEN_ENDPOINTS=tcp:0:interface=0.0.0.0`, nil},
		{`COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 tcp:65536:interface=0.0.0.0`, nil},
		{`COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=custom`, nil},
	} {
		if got := configuredSSHPorts([]byte(tc.in)); !slices.Equal(got, tc.want) {
			t.Errorf("configured ports = %v; want %v", got, tc.want)
		}
	}
}
