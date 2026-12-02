package web

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/networkshard/shardlure/internal/intel/bazaar"
	"github.com/networkshard/shardlure/internal/intel/otx"
	"github.com/networkshard/shardlure/internal/safefile"
	"github.com/networkshard/shardlure/internal/settings"
	"github.com/networkshard/shardlure/internal/store"
)

const (
	otxCandidateLimit = 32
	otxMaxFileBytes   = 8 << 20
	otxMaxReadBytes   = 32 << 20
	otxRequestBudget  = 80 * time.Second
)

var otxPreviewDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type campaignOTXReview struct {
	Digest string     `json:"digest"`
	Draft  *otx.Draft `json:"draft"`
}

func decodeCampaignOTX(w http.ResponseWriter, r *http.Request, out any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	return d.Decode(out) == nil && d.Decode(new(any)) == io.EOF
}

type otxPublisher interface {
	Find(context.Context, string) (string, error)
	Create(context.Context, otx.Pulse) (string, error)
}

type campaignOTXResponse struct {
	Configured bool                 `json:"configured"`
	State      string               `json:"state"`
	Reason     string               `json:"reason,omitempty"`
	Digest     string               `json:"digest,omitempty"`
	Pulse      *otx.Pulse           `json:"pulse,omitempty"`
	URL        string               `json:"url,omitempty"`
	submission *store.OTXSubmission // local reservation for reconciliation; never serialized
}

func (s *Server) campaignOTXKey() string {
	if s.keys == nil {
		return ""
	}
	return strings.TrimSpace(s.keys.Get(settings.KeyOTX))
}

func (s *Server) campaignOTXClient(key string) otxPublisher {
	if s.newOTXClient != nil {
		return s.newOTXClient(key)
	}
	return otx.NewClient(key)
}

func writeCampaignOTX(w http.ResponseWriter, status int, out campaignOTXResponse) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

func campaignOTXReceipt(configured bool, rec store.OTXSubmission) campaignOTXResponse {
	if otx.ValidID(rec.PulseID) {
		return campaignOTXResponse{Configured: configured, State: "published", URL: "https://otx.alienvault.com/pulse/" + strings.ToLower(rec.PulseID)}
	}
	reason := "A submission may already have reached OTX. Check OTX for the result; do not resend it."
	if !configured {
		reason = "Restore the OTX key used for submission to check this Pulse."
	}
	return campaignOTXResponse{Configured: configured, State: "pending", Reason: reason, submission: &rec}
}

func (s *Server) otxCampaign(w http.ResponseWriter, r *http.Request) (string, bool) {
	const tag = "campaign_otx"
	id := r.URL.Query().Get("id")
	if !campaignIDRe.MatchString(id) {
		http.Error(w, "invalid campaign ID", http.StatusBadRequest)
		return "", false
	}
	id, exists, err := s.st.ResolveCampaignID(r.Context(), id)
	if err != nil {
		httpError(w, tag, err, http.StatusInternalServerError)
		return "", false
	}
	if !exists {
		http.NotFound(w, r)
		return "", false
	}
	return id, true
}

func (s *Server) handleCampaignOTX(w http.ResponseWriter, r *http.Request) {
	id, ok := s.otxCampaign(w, r)
	if !ok {
		return
	}
	out, err := s.previewCampaignOTX(r.Context(), id, s.campaignOTXKey() != "")
	if err != nil {
		httpError(w, "campaign_otx_preview", err, http.StatusInternalServerError)
		return
	}
	writeCampaignOTX(w, http.StatusOK, out)
}

func (s *Server) previewCampaignOTX(ctx context.Context, id string, configured bool) (campaignOTXResponse, error) {
	rec, err := s.st.GetOTXSubmission(ctx, id)
	if err == nil {
		return campaignOTXReceipt(configured, rec), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return campaignOTXResponse{}, err
	}
	out := campaignOTXResponse{Configured: configured, State: "unavailable"}
	if !configured {
		out.Reason = "Set your AlienVault OTX API key in Settings to prepare a Pulse."
		return out, nil
	}
	rows, err := s.st.ListOTXEvidence(ctx, id, otxCandidateLimit+1)
	if err != nil {
		return out, err
	}
	if len(rows) == 0 {
		out.Reason = "No campaign download matches a first-hand archived URL and file hash."
		return out, nil
	}
	if len(rows) > otxCandidateLimit {
		out.Reason = "This campaign has too many archived URL and file pairs for one reviewed Pulse."
		return out, nil
	}
	if s.evidenceDir == "" {
		out.Reason = "The capture archive is not configured."
		return out, nil
	}
	evidenceDir, err := filepath.Abs(s.evidenceDir)
	if err != nil {
		return out, err
	}
	root, err := safefile.OpenRoot(evidenceDir)
	if err != nil {
		out.Reason = "The capture archive is unavailable."
		return out, nil
	}
	defer root.Close()

	// Only the observed indicator, time, and a controlled file-type label
	// cross the report boundary. No campaign names, notes or session metadata.
	items := make([]otx.Evidence, 0, len(rows))
	type archiveKey struct {
		path, hash string
		size       int64
	}
	verified := make(map[archiveKey]string)
	var bytesLeft int64 = otxMaxReadBytes
	now := time.Now()
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		at, err := time.Parse(time.RFC3339Nano, row.CapturedAt)
		if err != nil || at.IsZero() || at.After(now) || row.Size < bazaar.MinSampleBytes || row.Size > otxMaxFileBytes || otx.VetURL(row.URL) != nil {
			continue
		}
		k := archiveKey{row.Path, row.SHA256, row.Size}
		kind, seen := verified[k]
		if !seen {
			if row.Size > bytesLeft {
				out.Reason = "The archive is too large to verify safely in one preview."
				return out, nil
			}
			bytesLeft -= row.Size
			kind = otxArchiveKind(root, evidenceDir, row)
			verified[k] = kind
		}
		if kind != "" {
			items = append(items, otx.Evidence{URL: row.URL, SHA256: row.SHA256, FileKind: kind, CapturedAt: at})
		}
	}
	if len(items) == 0 {
		out.Reason = "No matching captures passed the archive and URL checks."
		return out, nil
	}
	p, err := otx.Build(items)
	if err != nil {
		out.Reason = err.Error() // Build returns only fixed, operator-safe policy errors.
		return out, nil
	}
	// The digest covers what would go to OTX, not internal identifiers. If
	// this set was already reserved via another campaign, use its receipt.
	rec, err = s.st.FindOTXSubmission(ctx, id, p.Name)
	if err == nil {
		return campaignOTXReceipt(configured, rec), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	wire, err := json.Marshal(p)
	if err != nil {
		return out, err
	}
	digest := sha256.Sum256(wire)
	out.State, out.Pulse, out.Digest = "ready", &p, hex.EncodeToString(digest[:])
	return out, nil
}

func (out campaignOTXResponse) withDraft(draft *otx.Draft) (campaignOTXResponse, error) {
	if draft == nil {
		return out, nil
	}
	edited, err := draft.Apply(*out.Pulse)
	if err != nil {
		return out, err
	}
	if edited.Name == out.Pulse.Name && edited.Description == out.Pulse.Description && slices.Equal(edited.Tags, out.Pulse.Tags) {
		return out, nil
	}
	// Include the base digest so a change in underlying evidence invalidates
	// approval even if editable fields have replaced all generated prose.
	wire, err := json.Marshal(edited)
	if err != nil {
		return out, err
	}
	d := sha256.New()
	d.Write([]byte(out.Digest))
	d.Write(wire)
	out.Pulse, out.Digest = &edited, hex.EncodeToString(d.Sum(nil))
	return out, nil
}

func (s *Server) handleCampaignOTXReview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	id, ok := s.otxCampaign(w, r)
	if !ok {
		return
	}
	var req campaignOTXReview
	if !decodeCampaignOTX(w, r, &req) || req.Draft == nil || !otxPreviewDigest.MatchString(req.Digest) {
		http.Error(w, "a current preview and Pulse draft are required", http.StatusBadRequest)
		return
	}
	out, err := s.previewCampaignOTX(r.Context(), id, s.campaignOTXKey() != "")
	if err != nil {
		httpError(w, "campaign_otx_review", err, http.StatusInternalServerError)
		return
	}
	if out.State != "ready" {
		writeCampaignOTX(w, http.StatusConflict, out)
		return
	}
	if req.Digest != out.Digest {
		writeCampaignOTXStale(w)
		return
	}
	out, err = out.withDraft(req.Draft)
	if err != nil {
		writeCampaignOTX(w, http.StatusUnprocessableEntity, campaignOTXResponse{Configured: true, State: "invalid", Reason: err.Error()})
		return
	}
	writeCampaignOTX(w, http.StatusOK, out)
}

func writeCampaignOTXStale(w http.ResponseWriter) {
	writeCampaignOTX(w, http.StatusConflict, campaignOTXResponse{Configured: true, State: "unavailable",
		Reason: "Campaign evidence or Pulse text changed. Review the current Pulse again before publishing."})
}

func otxArchiveKind(root *safefile.Root, dir string, row store.OTXEvidence) string {
	if row.Path == "" || !otxPreviewDigest.MatchString(row.SHA256) {
		return ""
	}
	abs, err := filepath.Abs(row.Path)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(dir, abs)
	if err != nil || filepath.Dir(rel) != "quarantine" {
		return ""
	}
	f, err := root.OpenRegular(rel)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() != row.Size {
		return ""
	}
	cls, err := bazaar.ClassifyFile(f)
	if err != nil || cls.Truncated || cls.HeaderMalformed {
		return ""
	}
	switch cls.FileKind {
	case "ELF", "Shell script", "Python script", "Perl script", "Ruby script":
	default:
		return ""
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, row.Size+1))
	if err != nil || n != row.Size || hex.EncodeToString(h.Sum(nil)) != row.SHA256 {
		return ""
	}
	return cls.FileKind
}

func (s *Server) handleCampaignOTXSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	id, ok := s.otxCampaign(w, r)
	if !ok {
		return
	}
	var req struct {
		campaignOTXReview
		Public bool `json:"public"`
	}
	if !decodeCampaignOTX(w, r, &req) || !req.Public || !otxPreviewDigest.MatchString(req.Digest) {
		http.Error(w, "explicit public approval and a current preview are required", http.StatusBadRequest)
		return
	}
	key := s.campaignOTXKey()
	out, err := s.previewCampaignOTX(r.Context(), id, key != "")
	if err != nil {
		httpError(w, "campaign_otx_preview", err, http.StatusInternalServerError)
		return
	}
	if out.State != "ready" {
		writeCampaignOTX(w, http.StatusConflict, out)
		return
	}
	evidenceTitle := out.Pulse.Name
	evidenceDigest := out.Digest
	out, err = out.withDraft(req.Draft)
	if err != nil {
		writeCampaignOTX(w, http.StatusUnprocessableEntity, campaignOTXResponse{Configured: true, State: "invalid", Reason: err.Error()})
		return
	}
	if req.Digest != out.Digest {
		writeCampaignOTXStale(w)
		return
	}
	ctx, cancel := campaignOTXRequest(w, r)
	defer cancel()
	client := s.campaignOTXClient(key)
	rec := store.OTXSubmission{CampaignID: id, Title: evidenceTitle, Digest: out.Digest}
	if out.Pulse.Name != evidenceTitle {
		rec.PublicTitle = out.Pulse.Name
	}
	found, err := client.Find(ctx, rec.LookupTitle())
	if err != nil {
		writeCampaignOTX(w, http.StatusBadGateway, campaignOTXResponse{Configured: true, State: "unavailable",
			Reason: "Could not check your OTX account. Nothing was sent; preview again to retry."})
		return
	}
	if found != "" && out.Digest != evidenceDigest {
		writeCampaignOTX(w, http.StatusConflict, campaignOTXResponse{Configured: true, State: "unavailable",
			Reason: "This title already exists on your OTX account. Nothing was sent; choose a different title."})
		return
	}
	claimed, err := s.st.ClaimOTXSubmission(ctx, rec)
	if err != nil {
		httpError(w, "campaign_otx_claim", err, http.StatusInternalServerError)
		return
	}
	if !claimed {
		existing, err := s.st.FindOTXSubmission(ctx, id, rec.Title)
		if errors.Is(err, sql.ErrNoRows) {
			writeCampaignOTX(w, http.StatusConflict, campaignOTXResponse{Configured: true, State: "unavailable",
				Reason: "This title is already reserved, or the campaign changed. Preview again and check the title."})
		} else if err != nil {
			httpError(w, "campaign_otx_claim", err, http.StatusInternalServerError)
		} else {
			writeCampaignOTX(w, http.StatusConflict, campaignOTXReceipt(true, existing))
		}
		return
	}
	if found == "" {
		found, err = client.Create(ctx, *out.Pulse)
	}
	if errors.Is(err, otx.ErrRejected) {
		// OTX returned a definite rejection, not a transport failure. Only
		// this path may clear a claim once a create could have been sent.
		if s.finishOTXClaim(w, ctx, rec, "") {
			writeCampaignOTX(w, http.StatusBadGateway, campaignOTXResponse{Configured: true, State: "unavailable",
				Reason: "OTX rejected the Pulse. Check the API key and account, then preview again."})
		}
		return
	}
	if err != nil || !otx.ValidID(found) {
		writeCampaignOTX(w, http.StatusAccepted, campaignOTXReceipt(true, rec))
		return
	}
	if s.finishOTXClaim(w, ctx, rec, found) {
		rec.PulseID = found
		writeCampaignOTX(w, http.StatusOK, campaignOTXReceipt(true, rec))
	}
}

func (s *Server) handleCampaignOTXReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	id, ok := s.otxCampaign(w, r)
	if !ok {
		return
	}
	key := s.campaignOTXKey()
	rec, err := s.st.GetOTXSubmission(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		out, previewErr := s.previewCampaignOTX(r.Context(), id, key != "")
		if previewErr != nil {
			httpError(w, "campaign_otx_reconcile", previewErr, http.StatusInternalServerError)
			return
		}
		if out.submission == nil {
			writeCampaignOTX(w, http.StatusConflict, out)
			return
		}
		rec, err = *out.submission, nil
	}
	if err != nil {
		httpError(w, "campaign_otx_reconcile", err, http.StatusInternalServerError)
		return
	}
	out := campaignOTXReceipt(key != "", rec)
	if out.State == "published" || key == "" {
		writeCampaignOTX(w, http.StatusOK, out)
		return
	}
	ctx, cancel := campaignOTXRequest(w, r)
	defer cancel()
	found, err := s.campaignOTXClient(key).Find(ctx, rec.LookupTitle())
	if err != nil || !otx.ValidID(found) {
		out.Reason = "OTX did not confirm this Pulse yet. The submission remains pending; check again instead of resending."
		writeCampaignOTX(w, http.StatusAccepted, out)
		return
	}
	if s.finishOTXClaim(w, ctx, rec, found) {
		rec.PulseID = found
		writeCampaignOTX(w, http.StatusOK, campaignOTXReceipt(true, rec))
	}
}

func campaignOTXRequest(w http.ResponseWriter, r *http.Request) (context.Context, context.CancelFunc) {
	// OTX can take longer than the dashboard's normal write timeout. Only
	// these explicit operations get a longer response deadline.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(otxRequestBudget + 6*time.Second))
	return context.WithTimeout(r.Context(), otxRequestBudget)
}

func (s *Server) finishOTXClaim(w http.ResponseWriter, ctx context.Context, rec store.OTXSubmission, pulseID string) bool {
	// Persist a known outcome even if the browser has disconnected. No
	// upstream writes run on this detached context.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
	defer cancel()
	var err error
	if pulseID == "" {
		err = s.st.ReleaseOTXSubmission(ctx, rec)
	} else {
		err = s.st.CompleteOTXSubmission(ctx, rec, pulseID)
	}
	if err != nil {
		logOperationError("campaign_otx_receipt", err)
		writeCampaignOTX(w, http.StatusAccepted, campaignOTXReceipt(true, rec))
		return false
	}
	return true
}
