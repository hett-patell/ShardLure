package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/pkg/models"
)

func TestPortWidgetLabelsDistinctEvidence(t *testing.T) {
	runTelemetryDOM(t, string(sensorActivityJS), `
answer = {windowEnd:stamp,total:2,portConfigAvailable:true,rows:[{port:2222,sessions:2,loginSessions:1,shellRequestSessions:0,archivedSFTPSessions:1}]};
await refreshSessionPorts('24h');
const list=lookup('port-list'), detail=list.children[0].children[0].children[2];
assert(detail && detail.textContent.includes('Login attempt: 1') && detail.textContent.includes('Shell request: 0') && detail.textContent.includes('Archived SFTP: 1'), 'per-port evidence not visible');
assert(list.dataset.caption.includes('can overlap') && list.dataset.caption.includes('not the sender'), 'scope or SFTP evidence overstated');
`)
}

func TestPortBehaviorResponseIsAggregateOnly(t *testing.T) {
	s, st := hasshTestServer(t)
	s.cowrieUnit = ""
	start := time.Now().UTC().Add(-time.Minute)
	for i, kind := range []models.EventKind{models.KindConnect, models.KindFailedKey, models.KindAccepted} {
		e := &models.Event{TS: start.Add(time.Duration(i) * time.Second), Source: models.SourceCowrie, Kind: kind,
			SrcIP: "192.0.2.18", ActorID: "cowrie:sensitive-fixture", SessionID: "sensitive-fixture", Raw: `{"dst_port":2222,"private":"sensitive-fixture"}`}
		if err := st.InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/intel/session-ports?window=1h", nil))
	var out sessionPortResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.Rows) != 1 ||
		out.Rows[0] != (sessionPortRow{Port: 2222, Sessions: 1, LoginSessions: 1}) || out.Total != 1 ||
		strings.Contains(rec.Body.String(), "sensitive-fixture") || strings.Contains(rec.Body.String(), "192.0.2.18") {
		t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body)
	}
}

func TestPortWidgetBoundsRowsWithoutHidingUnknown(t *testing.T) {
	runTelemetryDOM(t, string(sensorActivityJS), `
const many = Array.from({length:64},(_,i)=>({port:i+1,sessions:1}));
many.push({sessions:1});
const list=lookup('port-list');
renderSessionPorts(list,{total:65,rows:many,portConfigAvailable:false});
const rows=list.children[0].children;
assert(rows.length<=24 && rows.some(r=>r.children[0].textContent==='Unknown'), 'unbounded display or unknown port hidden');
assert(list.dataset.caption.includes('24 of 65'), 'truncation not disclosed');
`)
}
