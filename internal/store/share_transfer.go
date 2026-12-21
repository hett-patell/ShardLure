package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"github.com/networkshard/shardlure/pkg/models"
)

// CorroborateShareArtifact prefers independently downloaded bytes when a
// Cowrie upload or other non-network file event is the current best row.
// A retained upload hash proves the bytes we have, not wire completion.
// No raw event text is passed to the outbound provider.
func (s *Store) CorroborateShareArtifact(ctx context.Context, row Artifact, minimum int64) (Artifact, bool, error) {
	if row.Origin != "cowrie_file_download" && row.Origin != "cowrie_download" {
		return row, false, nil
	}
	suffix, eventKey := strings.CutPrefix(row.URL, "cowrie-event:")
	if !eventKey && !strings.HasPrefix(row.URL, "cowrie-download:") {
		return row, false, nil // older explicit artifact, with no synthetic key
	}
	if eventKey {
		id, err := strconv.ParseInt(suffix, 10, 64)
		if err == nil && id > 0 && strconv.FormatInt(id, 10) == suffix {
			observations, err := s.FileObservations(ctx, []*models.Event{{
				ID: id, Source: models.SourceCowrie, Kind: models.KindFileDown,
			}})
			if err != nil {
				return row, true, err
			}
			if observations[id].Activity == "download" {
				return row, false, nil
			}
		}
	}

	alternate, err := s.GetArtifactForShareBySHA(row.SHA256, SharePolicy{
		MinBytes: minimum, Origins: []string{"quarantine_fetch"},
	})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return row, true, err
	}
	if alternate != nil && alternate.Origin == "quarantine_fetch" && alternate.SHA256 == row.SHA256 &&
		alternate.LocalPath != "" && alternate.SizeBytes >= minimum && !alternate.LastSuccessfulFetchAt.IsZero() {
		return *alternate, false, nil
	}
	return row, true, nil
}
