package web

import (
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

const sensorActivityWindow = 24 * time.Hour

// Align the per-actor attack rate window with the sensor activity window.
const recentRateWindow = store.RecentRateWindow

// sensorActivityBlock is shared by both dashboard APIs. A nil Baseline means
// coverage is temporarily unavailable; a loaded baseline with too few observed
// days reports its coverage, but no comparison.
type sensorActivityBlock struct {
	WindowStart     time.Time               `json:"window_start"`
	WindowEnd       time.Time               `json:"window_end"`
	Cowrie          store.CowrieActivity    `json:"cowrie"`
	JournalAccepted int                     `json:"journal_accepted"`
	Baseline        *sensorActivityBaseline `json:"baseline"`
}

type sensorActivityBaseline struct {
	Start           time.Time `json:"start"`
	End             time.Time `json:"end"`
	ObservedDays    int       `json:"observed_days"`
	ExpectedDays    int       `json:"expected_days"`
	MinimumDays     int       `json:"minimum_days"`
	MedianConnected *float64  `json:"median_connected"`
	ConnectedRatio  *float64  `json:"connected_ratio"`
}

func buildSensorActivityBlock(activity store.WindowActivity, baseline *store.ActivityBaseline) sensorActivityBlock {
	out := sensorActivityBlock{
		WindowStart:     activity.Since.UTC(),
		WindowEnd:       activity.Until.UTC(),
		Cowrie:          activity.Cowrie,
		JournalAccepted: activity.JournalAccepted,
	}
	if baseline == nil {
		return out
	}
	out.Baseline = &sensorActivityBaseline{
		Start:           baseline.Start.UTC(),
		End:             baseline.End.UTC(),
		ObservedDays:    baseline.ObservedDays,
		ExpectedDays:    store.ActivityBaselineDays,
		MinimumDays:     store.ActivityBaselineMinDays,
		MedianConnected: baseline.MedianConnected,
	}
	if baseline.MedianConnected != nil {
		ratio := float64(activity.Cowrie.Connected) / *baseline.MedianConnected
		out.Baseline.ConnectedRatio = &ratio
	}
	return out
}
