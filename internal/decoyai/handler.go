// Package decoyai implements a passive, synthetic AI-key use sensor. It does
// not perform inference, execute anything in a request or contact a provider.
package decoyai

import (
	"bytes"
	"context"
	"crypto/hmac"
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
	keyPrefix  = "sl-decoy-"
	maxBody    = 64 << 10
	models     = `{"object":"list","data":[{"id":"sl-decoy","object":"model","owned_by":"shardlure"}]}`
	completion = `{"id":"sl-decoy","object":"chat.completion","model":"sl-decoy","choices":[{"index":0,"message":{"role":"assistant","content":"Mock response. No inference performed."},"finish_reason":"stop"}]}`
)

var (
	labelPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._-]{0,62}[A-Za-z0-9])?$`)
	keyPattern   = regexp.MustCompile(`^sl-decoy-[0-9a-f]{64}$`)
	errConfig    = errors.New("invalid decoy AI configuration")
)

// NewHandler accepts only a locally issued synthetic key: the "sl-decoy-"
// prefix and 32 random bytes encoded as lowercase hex. Only its SHA-256 digest
// survives configuration. Keep this handler on its own loopback listener.
func NewHandler(key, sensor, decoy string, save func(context.Context, [32]byte, string, string, time.Time, time.Time) error) (http.Handler, error) {
	if !keyPattern.MatchString(key) || save == nil {
		return nil, errConfig
	}
	for _, label := range []string{sensor, decoy} {
		if !labelPattern.MatchString(label) || strings.Contains(strings.ToLower(label), key[len(keyPrefix):]) {
			return nil, errConfig
		}
	}
	return &handler{keyDigest: sha256.Sum256([]byte(key)), sensor: sensor, decoy: decoy, save: save, now: time.Now, writing: make(chan struct{}, 1)}, nil
}

type handler struct {
	keyDigest     [32]byte
	sensor, decoy string
	save          func(context.Context, [32]byte, string, string, time.Time, time.Time) error
	now           func() time.Time
	writing       chan struct{}
	// Protected by writing. A durable digest handles a restart or another listener.
	lastSaved time.Time
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	u := r.URL
	if u.IsAbs() || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var method, response string
	switch u.EscapedPath() {
	case "/v1/models":
		method, response = http.MethodGet, models
	case "/v1/chat/completions":
		method, response = http.MethodPost, completion
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Sec-Fetch-Site")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	scheme, candidate, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if len(r.Header.Values("Authorization")) != 1 || !ok || !strings.EqualFold(scheme, "Bearer") || len(candidate) != len(keyPrefix)+64 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	got := sha256.Sum256([]byte(candidate))
	if subtle.ConstantTimeCompare(got[:], h.keyDigest[:]) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if method == http.MethodPost {
		contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || contentType != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength > maxBody {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if status := validateObject(w, r); status != 0 {
			w.WriteHeader(status)
			return
		}
	} else if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !h.observe(r.Context()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, response)
}

// Validate only the envelope. No message, model name, tool specification,
// request ID, header or client address crosses the save boundary.
func validateObject(w http.ResponseWriter, r *http.Request) int {
	body := http.MaxBytesReader(w, r.Body, maxBody)
	defer body.Close()
	buf, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	buf = bytes.Trim(buf, " \r\n\t")
	if len(buf) == 0 || buf[0] != '{' || !json.Valid(buf) {
		return http.StatusBadRequest
	}
	return 0
}

func (h *handler) observe(ctx context.Context) bool {
	// Fail fast under storage contention; unbounded writes or wait queues
	// aren't useful evidence. A retry can succeed after a failed write.
	select {
	case h.writing <- struct{}{}:
		defer func() { <-h.writing }()
	default:
		return false
	}
	observed := h.now().UTC()
	bucket := observed.Truncate(time.Minute)
	if bucket.Equal(h.lastSaved) {
		return true
	}
	mac := hmac.New(sha256.New, h.keyDigest[:])
	io.WriteString(mac, "shardlure.decoyai.use.v1\x00"+h.sensor+"\x00"+h.decoy+"\x00"+bucket.Format(time.RFC3339))
	var digest [32]byte
	mac.Sum(digest[:0])
	if h.save(ctx, digest, h.sensor, h.decoy, observed, observed) != nil {
		return false
	}
	h.lastSaved = bucket
	return true
}
