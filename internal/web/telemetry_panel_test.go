package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/networkshard/shardlure/internal/store"
	"github.com/networkshard/shardlure/pkg/models"
)

const telemetryDOM = `
const els = {};
const nodes = () => ({textContent:'', innerHTML:'', value:'transfers', hidden:false, dataset:{}, dateTime:'',
  children:[], append(...children) { this.children.push(...children); }, replaceChildren(...children) {this.children = children;},
  classList:{toggle() {}}, style:{setProperty() {}}, setAttribute() {}, contains(child) { return !!child && child.inside === this; },
  querySelector(sel) { return lookup(sel); }});
const lookup = id => (els[id] ||= nodes());
const document = { getElementById:lookup, querySelector:lookup, createDocumentFragment:nodes, createElement:nodes, activeElement:null };
const fmt = n => String(n), esc = String, fmtBytes = n => n + ' B', shortHash = x => x.slice(0,8);
const Filters = {window:'24h'};
const applyClientSearch = () => {};
let answer;
const fetch = () => Promise.resolve(answer ? {ok:true, json:async () => answer} : {ok:false});
const assert = (ok, msg) => { if (!ok) throw Error(msg); };
const stamp = '2026-11-01T03:04:05Z';
`

func runTelemetryDOM(t *testing.T, js, scenario string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "telemetry.js")
	src := telemetryDOM + js + "\n(async ()=>{\n" + scenario + "\n})().catch(e=>{console.error(e);process.exit(1)});"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(requireNode(t), path).CombinedOutput(); err != nil {
		t.Fatalf("telemetry browser logic: %v\n%s", err, out)
	}
}

func TestPortWidgetRetainsSnapshotOnRefreshFailure(t *testing.T) {
	runTelemetryDOM(t, string(sensorActivityJS), `
answer = {windowEnd:stamp,total:0,portConfigAvailable:true,rows:[{port:2022,sessions:0,configured:true}]};
await refreshSessionPorts('24h');
const note = lookup('ports-note'), date = lookup('ports-as-of'), list=lookup('port-list');
assert(date.dateTime === stamp && date.textContent.includes('2026'), 'full sample date missing');
assert(list.children.length && note.textContent.includes('No Cowrie sessions'), 'empty measured result misrepresented');
const first = list.children[0];
answer = null;
await refreshSessionPorts('24h');
assert(list.children[0] === first && date.dateTime === stamp, 'lost previous sample after refresh failure');
assert(note.dataset.state === 'stale' && note.textContent.includes('previous'), 'stale state hidden');
await refreshSessionPorts('1h');
assert(!list.children.length && date.hidden && note.dataset.state === 'error', 'new window inherited the previous result');
`)
}

func TestCaptureWidgetPreservesFocusedRowAndLastSample(t *testing.T) {
	a := strings.Index(intelHTML, "function activityLabel(")
	b := strings.Index(intelHTML, "document.getElementById('cap-scope').addEventListener")
	state := regexp.MustCompile(`(?m)^let captureRequest[^\n]*`).FindString(intelHTML)
	if a < 0 || b < a || state == "" {
		t.Fatal("capture widget source not found")
	}
	runTelemetryDOM(t, string(sensorActivityJS)+state+"\n"+intelHTML[a:b], `
const body = lookup('#capture-table tbody'), live = lookup('cap-live'), date = lookup('cap-as-of');
const summary = {total:1,fetched:1,capturing:0,totalBytes:10};
answer = {sampledAt:stamp,summary,rows:[{ts:stamp,activity:'upload',status:'archived'}]};
await refreshCapture();
assert(date.dateTime === stamp && live.dataset.state === 'ready', 'successful read not labeled');
const first = body.innerHTML;
document.activeElement = {inside:body};
answer = {sampledAt:'2026-11-02T03:04:05Z',summary,rows:[]};
await refreshCapture();
assert(body.innerHTML === first && date.dateTime === stamp, 'poll replaced a focused row or mislabeled old data');
document.activeElement = null;
flushCaptureAfterFocus();
assert(body.innerHTML.includes('No matching activity'), 'new snapshot not applied after focus moved');
answer = null;
await refreshCapture();
assert(live.dataset.state === 'stale' && date.dateTime.startsWith('2026-11-02') && body.innerHTML.includes('No matching activity'), 'same-window failure lost old snapshot');
lookup('cap-scope').value='uploads';
const pending = refreshCapture();
assert(live.dataset.state === 'loading' && date.hidden, 'filter change showed stale scope');
await pending;
assert(live.dataset.state === 'error', 'failed first refresh not announced');
`)
}

func TestOptionalFileAnnotationsDoNotHideSessionAndTimeline(t *testing.T) {
	s := newIntelTestServer(t, nil)
	if err := s.st.InsertEvent(&models.Event{TS: time.Now().Add(-time.Second), Kind: models.KindFileUp,
		Source: models.SourceCowrie, SessionID: "session", SrcIP: "192.0.2.5"}); err != nil {
		t.Fatal(err)
	}
	s.testFileObservations = func(context.Context, []*models.Event) (map[int64]store.FileObservation, error) {
		return nil, errors.New("private optional classification fixture")
	}
	for _, path := range []string{"/api/intel/session?id=session", "/api/intel/timeline"} {
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		var out struct {
			Unavailable bool              `json:"fileActivityUnavailable"`
			Lines       []json.RawMessage `json:"lines"`
			Events      []json.RawMessage `json:"events"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 ||
			!out.Unavailable || len(out.Lines)+len(out.Events) != 1 ||
			strings.Contains(w.Body.String(), "private optional classification fixture") {
			t.Errorf("%s dropped base telemetry or exposed internal details: %d %s", path, w.Code, w.Body)
		}
	}
}
