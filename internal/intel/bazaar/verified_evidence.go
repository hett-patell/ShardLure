package bazaar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/networkshard/shardlure/internal/safefile"
)

// The configurable limit may tighten, but not lift, the local snapshot bound.
const MaxSnapshotBytes int64 = 32 << 20

// Limit concurrent snapshots across preview and delivery. A delivery holds its
// slot through upload, when the multipart client also holds a bounded copy.
var evidenceSlots = make(chan struct{}, 2)

var (
	errEvidenceRoot   = errors.New("evidence root not configured")
	errEvidencePath   = errors.New("artifact is not a content-addressed archive file")
	errEvidenceSize   = errors.New("archived size differs or exceeds the inspection limit")
	errEvidenceHash   = errors.New("archived SHA-256 differs")
	errEvidenceRead   = errors.New("archive file unavailable")
	errEvidenceChange = errors.New("archive file changed during verification")
)

func snapshotLimit(maxBytes int64) int64 {
	if maxBytes <= 0 || maxBytes > MaxSnapshotBytes {
		return MaxSnapshotBytes
	}
	return maxBytes
}

func acquireEvidenceSlot(ctx context.Context) (func(), error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case evidenceSlots <- struct{}{}:
		return func() { <-evidenceSlots }, nil
	}
}

// VerifiedClassification is the advisory counterpart of Share's actual
// submission gate. It uses the same evidence verification and classification.
func VerifiedClassification(ctx context.Context, evidenceDir string, candidate Candidate, maxBytes int64) (Classification, error) {
	release, err := acquireEvidenceSlot(ctx)
	if err != nil {
		return Classification{}, err
	}
	defer release()
	_, cls, err := readVerifiedEvidence(ctx, evidenceDir, candidate, maxBytes)
	return cls, err
}

// readVerifiedEvidence returns a private snapshot. Classification, digest,
// and submission all use those exact bytes, never a second pathname open.
func readVerifiedEvidence(ctx context.Context, evidenceDir string, c Candidate, maxBytes int64) ([]byte, Classification, error) {
	if err := ctx.Err(); err != nil {
		return nil, Classification{}, err
	}
	if strings.TrimSpace(evidenceDir) == "" {
		return nil, Classification{}, errEvidenceRoot
	}
	if c.SizeBytes <= 0 || c.SizeBytes > snapshotLimit(maxBytes) {
		return nil, Classification{}, errEvidenceSize
	}
	expected, err := hex.DecodeString(c.SHA256)
	if err != nil || len(expected) != sha256.Size || strings.ToLower(c.SHA256) != c.SHA256 {
		return nil, Classification{}, errEvidencePath
	}
	dir, err := filepath.Abs(evidenceDir)
	if err != nil {
		return nil, Classification{}, errEvidenceRoot
	}
	path, err := filepath.Abs(c.LocalPath)
	if err != nil {
		return nil, Classification{}, errEvidencePath
	}
	rel, err := filepath.Rel(dir, path)
	if err != nil || (rel != filepath.Join("cowrie", c.SHA256) && rel != filepath.Join("quarantine", c.SHA256)) {
		return nil, Classification{}, errEvidencePath
	}
	root, err := safefile.OpenRoot(dir)
	if err != nil {
		return nil, Classification{}, errEvidenceRead
	}
	defer root.Close()
	f, err := root.OpenRegular(rel)
	if err != nil {
		return nil, Classification{}, errEvidenceRead
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, Classification{}, errEvidenceRead
	}
	if before.Size() != c.SizeBytes {
		return nil, Classification{}, errEvidenceSize
	}
	buf := make([]byte, int(c.SizeBytes)+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, Classification{}, errEvidenceRead
	}
	if n != int(c.SizeBytes) {
		return nil, Classification{}, errEvidenceSize
	}
	after, err := f.Stat()
	if err != nil || !safefile.SameFileState(before, after) {
		return nil, Classification{}, errEvidenceChange
	}
	buf = buf[:n]
	digest := sha256.Sum256(buf)
	if !bytes.Equal(expected, digest[:]) {
		return nil, Classification{}, errEvidenceHash
	}
	if err := ctx.Err(); err != nil {
		return nil, Classification{}, err
	}
	cls, err := classifyReader(bytes.NewReader(buf), int64(n))
	if err != nil {
		return nil, Classification{}, errEvidenceRead
	}
	return buf, cls.Outbound(), nil
}
