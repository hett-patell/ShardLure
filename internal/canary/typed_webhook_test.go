package canary

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Shapes based on Thinkst/canarytokens at 9204804: gather_alert_details,
// generate_webhook_test_payload, TokenAlertDetails, and the DNS, MCP and
// CreditCardV2 hit models. All fixtures are inert; no provider is contacted.
var kinds = []struct{ kind, channel, wire, extra string }{
	{"http", "HTTP", "web", `{"useragent":"fixture"}`},
	{"dns", "DNS", "dns", `{"time_hm":"12:30","time_ymd":"2026/01/01"}`},
	{"mcp", "HTTP", "mcp", `{"tool_called":"fixture","time_hm":"12:30"}`},
	{"credit_card", "HTTP", "credit_card_v2", `{"additional_info":{"merchant":"DO-NOT-STORE","status":"fixture"},"time_hm":"12:30"}`},
}

const typedSensor = "Lab Sensor"
const typedDecoy = "Lab Decoy"

func typedReceiver(t *testing.T, kind, id string) (http.Handler, *[]record) {
	t.Helper()
	rows := []record{}
	h, err := NewTypedHandler(kind, secret, id, typedSensor, typedDecoy, func(ctx context.Context, k [32]byte, s, d string, a, b time.Time) error {
		rows = append(rows, record{k, s, d, a, b})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, &rows
}

func shaped(channel, wire, id string, at time.Time, extra string) string {
	return fmt.Sprintf(`{"channel":%q,"token_type":%q,"token":%q,"time":%q,"src_ip":"192.0.2.1","memo":"DO-NOT-STORE","manage_url":"https://fixture.invalid/manage","public_domain":"example.invalid","additional_data":%s}`, channel, wire, id, at.UTC().Format(layout), extra)
}

func TestTypedReceiptsAndRetryDomains(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Second)
	keys := map[[32]byte]bool{}
	for _, tt := range kinds {
		h, rows := typedReceiver(t, tt.kind, token)
		for _, extra := range []string{tt.extra, `{"different":"metadata"}`} {
			w := post(h, "/canary/"+secret, shaped(tt.channel, tt.wire, token, at, extra))
			if w.Code != 200 || w.Body.Len() != 0 {
				t.Fatalf("%s receipt: %d", tt.kind, w.Code)
			}
		}
		if len(*rows) != 2 {
			t.Fatal(tt.kind, " saves:", len(*rows))
		}
		a, b := (*rows)[0], (*rows)[1]
		if a.key != b.key || keys[a.key] || a.sensor != typedSensor || a.decoy != typedDecoy || !a.trigger.Equal(at) || a.receipt.Before(at) {
			t.Fatal(tt.kind, " incorrect projection/digest")
		}
		keys[a.key] = true
		if tt.kind == "http" && a.key != sha256.Sum256([]byte("shardlure.canary.web.v1\x00"+token+"\x00"+at.Format(time.RFC3339))) {
			t.Fatal("HTTP receipt identity changed")
		}
	}
}

func TestConfiguredTypeAndHTTPOnlyProbe(t *testing.T) {
	at := time.Now().UTC()
	for _, tt := range kinds {
		t.Run(tt.kind, func(t *testing.T) {
			for _, id := range []string{"", token} {
				h, rows := typedReceiver(t, tt.kind, id)
				if got := post(h, "/canary/"+secret, shaped("HTTP", tt.wire, validationID, at, `{}`)).Code; got != 200 {
					t.Fatalf("setup probe status %d", got)
				}
				if id == "" && post(h, "/canary/"+secret, shaped(tt.channel, tt.wire, token, at, tt.extra)).Code < 400 {
					t.Fatal("real token in bootstrap")
				}
				for _, other := range kinds {
					if other.kind == tt.kind {
						continue
					}
					for _, body := range []string{shaped(other.channel, other.wire, token, at, other.extra), shaped("HTTP", other.wire, validationID, at, `{}`)} {
						if post(h, "/canary/"+secret, body).Code < 400 {
							t.Fatal("accepted unrelated type", other.kind)
						}
					}
				}
				for _, body := range []string{shaped("DNS", tt.wire, validationID, at, `{}`), shaped("Other", tt.wire, token, at, `{}`), shaped(tt.channel, tt.wire, strings.Repeat("z", 25), at, `{}`)} {
					if post(h, "/canary/"+secret, body).Code < 400 {
						t.Fatal("accepted wrong channel or token")
					}
				}
				if tt.kind == "dns" && post(h, "/canary/"+secret, shaped("HTTP", "dns", token, at, `{}`)).Code < 400 {
					t.Fatal("allowed bootstrap channel for real DNS alert")
				}
				if len(*rows) != 0 {
					t.Fatal("unexpected receipt")
				}
			}
		})
	}
}

func TestRefuseUnsupportedConfigAndCardIssuance(t *testing.T) {
	okSave := func(context.Context, [32]byte, string, string, time.Time, time.Time) error { return nil }
	if _, err := NewTypedHandler("credit_card", secret, token, typedSensor, "Unsafe Label 123", okSave); err == nil {
		t.Fatal("accepted numeric label in credit-card mode")
	}
	for _, accidentallyConfigured := range []string{strings.ToUpper(secret), strings.ToUpper(token)} {
		if _, err := NewTypedHandler("http", secret, token, typedSensor, accidentallyConfigured, okSave); err == nil {
			t.Fatal("accepted a case-modified credential as a label")
		}
	}
	for _, kind := range []string{"", "*", "cc", "mcp_json", "MCP", "credit_card_v2", " dns "} {
		if _, err := NewTypedHandler(kind, secret, token, sensor, decoy, okSave); err == nil {
			t.Fatal("accepted unsupported kind", kind)
		}
	}
	h, rows := typedReceiver(t, "credit_card", token)
	at := time.Now().UTC()
	good := shaped("HTTP", "credit_card_v2", token, at, `{}`)
	for _, body := range []string{
		shaped("HTTP", "cc", token, at, `{}`),
		`{"token_type":"credit_card_v2","card_number":"NOT-A-CARD","cvv":"NOT-A-CODE"}`,
		strings.Replace(good, `"channel":`, `"cvv":"DO-NOT-STORE","channel":`, 1),
		`{"trigger_type":"issuing.transaction.failed","merchant":"placeholder"}`,
	} {
		if w := post(h, "/canary/"+secret, body); w.Code < 400 || w.Body.Len() != 0 {
			t.Fatal("accepted or echoed non-alert card object")
		}
	}
	if len(*rows) != 0 {
		t.Fatal("persisted non-alert")
	}
}
