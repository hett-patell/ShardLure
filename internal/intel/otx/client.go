package otx

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	baseURL           = "https://otx.alienvault.com"
	myPulsesPath      = "/api/v1/pulses/my"
	createPulsePath   = "/api/v1/pulses/create"
	providerTimeout   = 65 * time.Second
	maxFindPages      = 4
	findPageSize      = 50
	maxFindCandidates = maxFindPages * findPageSize
	maxListResponse   = 2 << 20
	maxCreateResponse = 64 << 10
)

// ErrRejected means Create received a definitive provider rejection. All other
// errors leave the result uncertain and must not authorize a repeat POST.
var ErrRejected = errors.New("OTX rejected pulse creation")

// Client accesses OTX's pulse API. It never uses URL analysis endpoints.
type Client struct {
	key  string
	http *http.Client
}

var providerTransport = func() *http.Transport {
	// Avoid implicit retries on stale pooled connections and HTTP/2 streams.
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableKeepAlives = true
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	return t
}()

// NewClient configures authenticated, redirect-free access to OTX.
func NewClient(key string) *Client {
	return &Client{key: key, http: &http.Client{
		Transport: providerTransport,
		Timeout:   providerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// ValidID reports whether id is an OTX pulse ObjectID (24 hexadecimal digits).
func ValidID(id string) bool {
	var decoded [12]byte
	if len(id) != hex.EncodedLen(len(decoded)) {
		return false
	}
	_, err := hex.Decode(decoded[:], []byte(id))
	return err == nil
}

type pulseRecord struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Public json.RawMessage `json:"public"`
}

// Find looks for an exact title on the authenticated owner's feed. An empty
// ID with no error means the bounded search reached the end without a match.
// Multiple matches or an incomplete search do not indicate absence.
func (c *Client) Find(ctx context.Context, name string) (string, error) {
	if !validPulseTitle(name) {
		return "", errors.New("OTX lookup requires a valid pulse title")
	}
	ctx, cancel := context.WithTimeout(ctx, providerTimeout)
	defer cancel()

	query := url.Values{"q": {`name:"` + name + `"`}, "limit": {strconv.Itoa(findPageSize)}}
	var id string
	var candidates int
	for page := 1; page <= maxFindPages; page++ {
		// Never follow a provider-supplied pagination URL with the API key.
		query.Set("page", strconv.Itoa(page))
		var result struct {
			Results []pulseRecord `json:"results"`
			Next    string        `json:"next"`
		}
		if err := c.request(ctx, http.MethodGet, myPulsesPath+"?"+query.Encode(), nil, maxListResponse, &result); err != nil {
			return "", err
		}
		if result.Results == nil {
			return "", errors.New("OTX pulse lookup returned an invalid list")
		}
		candidates += len(result.Results)
		if candidates > maxFindCandidates {
			break
		}
		for _, pulse := range result.Results {
			if pulse.Name == "" {
				return "", errors.New("OTX pulse lookup returned a record without a title")
			}
			if pulse.Name != name {
				continue
			}
			if public := string(pulse.Public); public != "true" && public != "1" {
				return "", errors.New("OTX title already belongs to a pulse that is not public")
			}
			if !ValidID(pulse.ID) {
				return "", errors.New("OTX pulse lookup returned an invalid matching pulse ID")
			}
			match := strings.ToLower(pulse.ID)
			if id != "" && id != match {
				return "", errors.New("OTX pulse lookup found multiple exact title matches")
			}
			id = match
		}
		if result.Next == "" {
			return id, nil
		}
		if candidates == maxFindCandidates {
			break
		}
	}
	return "", errors.New("OTX pulse lookup exceeded its search limit")
}

// Create makes one POST for a reviewed pulse. URLs must be explicitly inactive.
func (c *Client) Create(ctx context.Context, p Pulse) (string, error) {
	for _, indicator := range p.Indicators {
		switch indicator.Type {
		case urlType:
			if indicator.IsActive == nil || *indicator.IsActive {
				return "", errors.New("OTX URL indicators must be explicitly inactive")
			}
		case shaType:
		default:
			return "", errors.New("unsupported OTX pulse indicator type")
		}
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", errors.New("could not encode the OTX pulse")
	}
	var result pulseRecord
	if err := c.request(ctx, http.MethodPost, createPulsePath, body, maxCreateResponse, &result); err != nil {
		return "", err
	}
	if !ValidID(result.ID) {
		return "", errors.New("OTX creation returned no valid pulse ID")
	}
	return strings.ToLower(result.ID), nil
}

func (c *Client) request(ctx context.Context, method, endpoint string, body []byte, limit int64, dst any) error {
	operation := "lookup"
	if method == http.MethodPost {
		operation = "creation"
	}
	if c.key == "" {
		return errors.New("OTX API key is not configured")
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+endpoint, reader)
	if err != nil {
		return fmt.Errorf("could not construct OTX %s request", operation)
	}
	req.Header.Set("X-OTX-API-KEY", c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("OTX %s request did not complete: %w", operation, ctx.Err())
		}
		return fmt.Errorf("OTX %s request did not complete", operation)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if method == http.MethodPost {
			switch resp.StatusCode {
			case 400, 401, 403, 422, 429:
				return fmt.Errorf("%w (HTTP %d)", ErrRejected, resp.StatusCode)
			}
		}
		return fmt.Errorf("OTX %s failed (HTTP %d)", operation, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("could not read OTX %s response", operation)
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("OTX %s response exceeded the size limit", operation)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("OTX %s returned invalid JSON", operation)
	}
	return nil
}
