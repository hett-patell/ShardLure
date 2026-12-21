package hostsvc

import (
	"os"
	"path/filepath"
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

func TestConfiguredSSHPortsRequiresRecognizedSetting(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nprintf '%s\\n' \"$TEST_COWRIE_ENV\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		env   string
		ports []int
	}{
		{"TZ=UTC", nil},
		{"COWRIE_SSH_LISTEN_ENDPOINTS=tcp:0:interface=127.0.0.1", nil},
		{`"COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=127.0.0.1 unsupported"`, nil},
		{`"OTHER=not a listener COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=127.0.0.1"`, nil},
		{`SOME=other "COWRIE_SSH_LISTEN_ENDPOINTS=tcp:2022:interface=127.0.0.1 tcp:2222:interface=127.0.0.1"`, []int{2022, 2222}},
	} {
		t.Setenv("TEST_COWRIE_ENV", tc.env)
		got, known := ConfiguredSSHPorts(t.Context(), "test-unit")
		if known != (len(tc.ports) > 0) || !slices.Equal(got, tc.ports) {
			t.Errorf("setting=%q got %v, known=%t; want %v", tc.env, got, known, tc.ports)
		}
	}
}
