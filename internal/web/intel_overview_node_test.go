package web

import (
	"os/exec"
	"testing"
)

// Exercise the shipped polling and detail code with controlled, inert promises.
// No browser, external provider, or network sockets are used by this harness.
func TestIntelOverviewInteractions(t *testing.T) {
	node := requireNode(t)
	if out, err := exec.CommandContext(t.Context(), node, "--test", "testdata/intel-overview.cjs").CombinedOutput(); err != nil {
		t.Fatalf("Intel overview DOM checks: %v\n%s", err, out)
	}
}
