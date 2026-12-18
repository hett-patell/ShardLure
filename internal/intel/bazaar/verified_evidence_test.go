package bazaar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Uses inert text and a dry-run, so neither real samples nor external
// endpoints are involved.
func TestShareRejectsUnverifiedEvidence(t *testing.T) {
	root := t.TempDir()
	bucket := filepath.Join(root, "quarantine")
	if err := os.Mkdir(bucket, 0o700); err != nil {
		t.Fatal(err)
	}
	expected := "#!/bin/sh\n# xmrig marker for classification; synthetic fixture only\n# nothing executes\n"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(expected)))
	candidate := Candidate{SHA256: digest, SizeBytes: int64(len(expected)), Origin: "quarantine_fetch", ObservedAt: time.Now()}
	candidate.LocalPath = filepath.Join(bucket, digest)
	if err := os.WriteFile(candidate.LocalPath, []byte(strings.Replace(expected, "nothing", "NOTHING", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var status string
	opts := Options{EvidenceDir: root, DryRun: true, OnProgress: func(_ Candidate, _ Classification, result *Result, _ error) {
		if result != nil {
			status = result.Status
		}
	}}

	n, skipped, err := Share(context.Background(), newMemRecorder(), []Candidate{candidate}, opts)
	if err != nil || n != 0 || skipped != 1 || status != "skipped" {
		t.Fatalf("unverified evidence: got upload=%d skip=%d status=%q error=%v", n, skipped, status, err)
	}
}

// archiveShareFixtures converts existing inert stimuli to real evidence files;
// the old fixture labels are simply unique markers in distinct samples.
func archiveShareFixtures(t *testing.T, root string, candidates []Candidate) []Candidate {
	t.Helper()
	bucket := filepath.Join(root, "cowrie")
	if err := os.MkdirAll(bucket, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range candidates {
		c := &candidates[i]
		body, err := os.ReadFile(c.LocalPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(body), "\x7fELF") {
			body = append(body, []byte("\n# inert fixture "+c.SHA256)...)
		}
		c.SHA256 = fmt.Sprintf("%x", sha256.Sum256(body))
		c.SizeBytes = int64(len(body))
		c.LocalPath = filepath.Join(bucket, c.SHA256)
		if err := os.WriteFile(c.LocalPath, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return candidates
}
