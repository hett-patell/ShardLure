// Package canary receives explicitly configured Thinkst generic alert webhooks.
// It does not generate or visit token URLs. Do not mount it on the dashboard.
package canary

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	validationID = "a+test+token" // OSS generate_webhook_test_payload (generic).
	providerTime = "2006-01-02 15:04:05 (UTC)"
	maxBody      = 64 << 10
)

var (
	validSecret = regexp.MustCompile(`^[0-9a-f]{64}$`)
	validID     = regexp.MustCompile(`^[0-9a-z]{25}$`) // Thinkst CANARYTOKEN_ALPHABET / LENGTH
	validLabel  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._-]{0,62}[A-Za-z0-9])?$`)
	errInvalid  = errors.New("invalid webhook")
)

type saveEvent func(context.Context, [32]byte, string, string, time.Time, time.Time) error

// NewHandler accepts the generic webhook for one manually created HTTP token.
// The secret is 32 random bytes represented in lowercase hex; the public-facing
// relay must protect it with TLS and redact its path from all access logs.
// With no expectedToken, only the provider's validation message can succeed.
func NewHandler(secret, expectedToken, sensor, decoy string, save func(context.Context, [32]byte, string, string, time.Time, time.Time) error) (http.Handler, error) {
	return NewTypedHandler("http", secret, expectedToken, sensor, decoy, save)
}

// NewTypedHandler receives generic alerts for one token on a dedicated route.
// HTTP, DNS, MCP and V2 credit-card are explicit contracts; token creation,
// payment processing, MCP tools, DNS resolution and web visits are not supported.
// The private credit-card receiver projects only the same metadata as other
// receivers and must not be given payment card details in configuration labels.
// Neither the path nor a notification is proof of a particular user's actions.
func NewTypedHandler(kind, secret, expectedToken, sensor, decoy string, save func(context.Context, [32]byte, string, string, time.Time, time.Time) error) (http.Handler, error) {
	var channel, wireType string
	// Thinkst/canarytokens @ 9204804: constants.py, channel.py, channel_http.py,
	// channel_dns.py, models/common.py. Credit-card V2 and MCP use HTTP ingress.
	switch kind {
	case "http":
		channel, wireType = "HTTP", "web"
	case "dns":
		channel, wireType = "DNS", "dns"
	case "mcp":
		channel, wireType = "HTTP", "mcp"
	case "credit_card":
		channel, wireType = "HTTP", "credit_card_v2"
	default:
		return nil, errors.New("unsupported canary receipt type")
	}
	if !validSecret.MatchString(secret) || expectedToken != "" && !validID.MatchString(expectedToken) || save == nil {
		return nil, errors.New("invalid canary receiver configuration")
	}
	for _, label := range []string{sensor, decoy} {
		// Card receipts use digit-free labels to prevent accidentally
		// treating a card number, expiry, or CVC as display metadata.
		lower := strings.ToLower(label)
		if !validLabel.MatchString(label) || strings.Contains(lower, secret) || expectedToken != "" && strings.Contains(lower, expectedToken) || kind == "credit_card" && strings.ContainsAny(label, "0123456789") {
			return nil, errors.New("invalid canary sensor or decoy label")
		}
	}
	return &receiver{channel: channel, wireType: wireType, path: "/canary/" + secret, token: expectedToken, sensor: sensor, decoy: decoy, save: save}, nil
}

type receiver struct {
	path, token, sensor, decoy, channel, wireType string
	save                                          saveEvent
}

func (h *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// Compare the exact spelling, including escaping and trailing query markers.
	// Requests from browsers do not belong at a machine-to-machine ingress.
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.IsAbs() || r.URL.Fragment != "" || subtle.ConstantTimeCompare([]byte(r.URL.EscapedPath()), []byte(h.path)) != 1 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Sec-Fetch-Site")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || contentType != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	defer body.Close()
	buf, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	msg, err := parseMessage(buf, h.wireType == "credit_card_v2")
	// Thinkst's generic setup probe always says HTTP, even for a DNS token.
	// It must not relax the production delivery channel or create a receipt.
	wantChannel := h.channel
	if msg.token == validationID {
		wantChannel = "HTTP"
	}
	if err != nil || msg.channel != wantChannel || msg.tokenType != h.wireType {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	triggered, err := time.Parse(providerTime, msg.when)
	received := time.Now().UTC()
	if err != nil || triggered.Format(providerTime) != msg.when || triggered.After(received.Add(5*time.Minute)) || triggered.Before(received.Add(-30*24*time.Hour)) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if msg.token == validationID {
		w.WriteHeader(http.StatusOK)
		return
	}
	if h.token == "" || subtle.ConstantTimeCompare([]byte(msg.token), []byte(h.token)) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// The provider gives only whole seconds and no delivery ID. Collapse a
	// same-token same-second notification, not sessions, IPs or all-time hits.
	digest := sha256.Sum256([]byte("shardlure.canary." + h.wireType + ".v1\x00" + h.token + "\x00" + triggered.Format(time.RFC3339)))
	if err := h.save(r.Context(), digest, h.sensor, h.decoy, triggered, received); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type alert struct{ channel, tokenType, token, when string }

// Keep only the four protocol fields. Additional provider fields, including
// the privileged management URL, are never interpreted, persisted or echoed.
func parseMessage(buf []byte, strictCard bool) (alert, error) {
	var a alert
	d := json.NewDecoder(bytes.NewReader(buf))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return a, errInvalid
	}
	seen := make(map[string]bool)
	fields := map[string]*string{"channel": &a.channel, "token_type": &a.tokenType, "token": &a.token, "time": &a.when}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok || seen[key] {
			return a, errInvalid
		}
		seen[key] = true
		if dst, ok := fields[strings.ToLower(key)]; ok {
			if _, exact := fields[key]; !exact {
				return a, errInvalid
			}
			if err := d.Decode(dst); err != nil || *dst == "" {
				return a, errInvalid
			}
		} else {
			// A card issuance/download object is not an alert. Reject unknown
			// top-level fields for card receipts rather than accepting payment
			// processor requests. Only the upstream alert schema is allowed.
			if strictCard {
				switch key {
				case "src_ip", "src_data", "memo", "manage_url", "additional_data", "public_domain":
				default:
					return a, errInvalid
				}
			}
			var discard json.RawMessage
			if err := d.Decode(&discard); err != nil {
				return a, errInvalid
			}
		}
	}
	if t, err = d.Token(); err != nil || t != json.Delim('}') {
		return a, errInvalid
	}
	if _, err = d.Token(); err != io.EOF {
		return a, errInvalid
	}
	if a.channel == "" || a.tokenType == "" || a.token == "" || a.when == "" {
		return a, errInvalid
	}
	return a, nil
}
