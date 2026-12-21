package tui

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

func TestDashboardDisplaysUntrustedFieldsAsVisibleText(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sample.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	const username = "café\tguest"
	a := &models.Actor{ID: "id\tX", Source: models.SourceCowrie, PrimaryIP: "ip\tX", Playbook: "book\tX", UsernameHash: "hash\tX", FirstSeen: now, LastSeen: now}
	e := &models.Event{TS: now, Source: a.Source, Kind: "kind\tX", SrcIP: "src\tX", Username: username, ActorID: a.ID}
	if err := st.AppendEventsAndUpsertActorsAgg([]*models.Event{e}, []*models.AggregatedActor{{Actor: a, Users: map[string]int{username: 1}}}); err != nil {
		t.Fatal(err)
	}

	m := newModel(st, "sample\tdb")
	if m.err != nil {
		t.Fatal(m.err)
	}
	m.Update(tea.WindowSizeMsg{Width: 180, Height: 50})
	m.err = errors.New("sample\terror")

	for _, tc := range []struct {
		panel, output string
		want          []string
	}{
		{"table", m.actors.View(), []string{`ip\x09X`, `book\x09X`}},
		{"feed", m.events.View(), []string{`kind\x09X`, `src\x09X`, `café\x09guest`, `id\x09X`}},
		{"detail", m.detail.View(), []string{`ip\x09X`, `book\x09X`, `hash\x09X`, `id\x09X`, `café\x09guest`}},
		{"status", m.View(), []string{`sample\x09db`, `sample\x09error`}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.output, want) {
				t.Errorf("%s missing visible text %q", tc.panel, want)
			}
		}
	}
}
