package actor

import (
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestDownloadActorConfidenceRequiresObservedHash(t *testing.T) {
	for _, tc := range []struct {
		name string
		sha  string
		want int
	}{
		{"download without a reported hash", "", ConfidenceCowrieBase},
		{"download with Cowrie-recorded hash", strings.Repeat("a", 64), ConfidenceCowriePayload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := &models.Event{TS: time.Now(), Source: models.SourceCowrie, Kind: models.KindFileDown,
				SrcIP: "192.0.2.10", Command: "https://example.invalid/manual.pdf", SHA256: tc.sha}
			actors := BuildFromCowrieAggregated([]*models.Event{event}, AdminSet(nil))
			if len(actors) != 1 || actors[0].Actor.Confidence != tc.want {
				t.Fatalf("got %+v, want one actor with confidence %d", actors, tc.want)
			}
		})
	}
}
