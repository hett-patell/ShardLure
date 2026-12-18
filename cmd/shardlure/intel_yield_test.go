package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/config"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
	"gopkg.in/yaml.v3"
)

func TestIntelYieldCLIReadOnly(t *testing.T) {
	if os.Getenv("SHARDLURE_TEST_INTEL_YIELD_MAIN") == "1" {
		os.Args = []string{"shardlure", "-config", os.Getenv("SHARDLURE_TEST_YIELD_CFG"),
			"intel-yield", "--end-exclusive", os.Getenv("SHARDLURE_TEST_YIELD_END")}
		flag.CommandLine = flag.NewFlagSet("shardlure", flag.ExitOnError)
		main()
		os.Exit(0)
	}
	end := time.Now().UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -7)
	base := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(base, "DB # with spaces")
	cfgPath := filepath.Join(base, "shardlure.yaml")
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	run := func() *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestIntelYieldCLIReadOnly$")
		cmd.Env = append(os.Environ(), "SHARDLURE_TEST_INTEL_YIELD_MAIN=1", "SHARDLURE_TEST_YIELD_CFG="+cfgPath, "SHARDLURE_TEST_YIELD_END="+end.Format(time.DateOnly))
		return cmd
	}
	cmd := run()
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("missing database was accepted: %s", out)
	}
	if _, err := os.Lstat(cfg.DataDir); !os.IsNotExist(err) {
		t.Fatalf("command created the source directory: %v", err)
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Leave the writer open: using SQLite immutable=1 would miss WAL commits.
	ev := models.Event{
		TS:     start.Add(time.Hour),
		Source: models.SourceCowrie, Kind: models.KindConnect,
		SessionID: "private-fixture-session", SrcIP: "192.0.2.73", ActorID: "fixture-actor", Raw: `{"dst_port":22}`,
	}
	if err := st.InsertEvent(&ev); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.DBPath(), 0640); err != nil {
		t.Fatal(err)
	}
	out, err := run().Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("report failed: %s", ee.Stderr)
		}
		t.Fatal(err)
	}
	var got struct {
		Start  string `json:"start_utc"`
		End    string `json:"end_utc_exclusive"`
		Access struct {
			Connected int64 `json:"connected_sessions"`
		} `json:"access"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Start != start.Format(time.RFC3339) || got.End != end.Format(time.RFC3339) || got.Access.Connected != 1 {
		t.Fatalf("wrong report window or missing WAL row: %s", out)
	}
	for _, secret := range []string{ev.SessionID, ev.SrcIP, cfg.DBPath()} {
		if bytes.Contains(out, []byte(secret)) {
			t.Fatal("report exposed a non-aggregate value")
		}
	}
	info, err := os.Stat(cfg.DBPath())
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("report changed database permissions: %v, %v", info, err)
	}
}
