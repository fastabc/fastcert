package webapi

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
)

// PublishTarget is an explicitly configured host deployment destination. The
// request never supplies a filesystem root, path, command, key flag or callback.
// Authorize must enforce target and certificate scope for the current principal.
// Publish must be local, bounded, synchronous and idempotent per cert/generation/
// fingerprint; it runs under the certificate fence and must not reenter Manager
// or its store. Return only verified relative file names, not absolute paths.
type PublishTarget struct {
	ID         string
	Name       string
	Node       string
	Layout     string
	IncludeKey bool
	Authorize  func(r *http.Request, certID string) error
	Publish    func(context.Context, string, fastcert.CertificateBundle) (PublishedReceipt, error)
}

// PublishedReceipt is the verified on-disk result from the configured callback.
// This is not a claim that another service has reloaded the files.
type PublishedReceipt struct {
	Generation        uint64   `json:"generation"`
	SHA256Fingerprint string   `json:"sha256_fingerprint"`
	Files             []string `json:"files"`
}

type publishTargetView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Node       string `json:"node"`
	Layout     string `json:"layout"`
	IncludeKey bool   `json:"include_key"`
}

var targetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func normalizePublishTargets(in []PublishTarget) map[string]PublishTarget {
	targets := make(map[string]PublishTarget, len(in))
	seen := make(map[string]bool, len(in))
	for _, target := range in {
		if seen[target.ID] {
			delete(targets, target.ID)
			continue
		}
		seen[target.ID] = true
		if !targetIDPattern.MatchString(target.ID) || target.Name == "" || target.Node == "" || target.Layout == "" || target.Authorize == nil || target.Publish == nil {
			continue
		}
		targets[target.ID] = target
	}
	return targets
}

func (a *api) listPublishTargets(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.publish_targets", false) {
		return
	}
	id := r.PathValue("id")
	if _, err := a.cfg.Manager.Get(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	out := make([]publishTargetView, 0, len(a.targets))
	for _, target := range a.targets {
		if target.Authorize(r, id) != nil {
			continue
		}
		out = append(out, publishTargetView{target.ID, target.Name, target.Node, target.Layout, target.IncludeKey})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	_ = httpx.WriteJSON(w, http.StatusOK, out)
}

type publishInput struct {
	TargetID            string `json:"target_id"`
	ExpectedGeneration  uint64 `json:"expected_generation"`
	ExpectedFingerprint string `json:"expected_fingerprint"`
}

func (a *api) publish(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(w, r, "certificates.publish", false) {
		return
	}
	var body publishInput
	if !decodeBody(w, r, &body, false) {
		return
	}
	rawFP, err := hex.DecodeString(body.ExpectedFingerprint)
	if !targetIDPattern.MatchString(body.TargetID) || body.ExpectedGeneration == 0 || err != nil || len(rawFP) != 32 {
		writeError(w, fastcert.ErrValidation)
		return
	}
	target, ok := a.targets[body.TargetID]
	if !ok {
		writeError(w, fastcert.ErrNotFound)
		return
	}
	id := r.PathValue("id")
	if err := target.Authorize(r, id); err != nil {
		writeError(w, fastcert.ErrForbidden)
		return
	}
	if target.IncludeKey && !a.authorize(w, r, "certificates.publish_key", true) {
		return
	}
	actor := a.actor(r)
	audit := func(outcome string) error {
		if a.cfg.AuditHook == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		return a.cfg.AuditHook(ctx, fastcert.AuditEvent{Action: "certificates.publish", CertID: id, Actor: actor, Outcome: outcome, OccurredAt: time.Now().UTC(), Metadata: map[string]string{"target_id": target.ID}})
	}
	if err := audit("requested"); err != nil {
		writeError(w, fastcert.ErrForbidden)
		return
	}
	var result PublishedReceipt
	err = a.cfg.Manager.WithPublishedBundle(r.Context(), id, body.ExpectedGeneration, strings.ToUpper(body.ExpectedFingerprint), target.IncludeKey, actor, func(ctx context.Context, b fastcert.CertificateBundle) error {
		result, err = target.Publish(ctx, id, b)
		if err != nil {
			return err
		}
		if result.Generation != b.Generation || !strings.EqualFold(result.SHA256Fingerprint, b.Info.SHA256Fingerprint) || !validPublishedFiles(result.Files) {
			return errors.New("unverified publish receipt")
		}
		result.SHA256Fingerprint = b.Info.SHA256Fingerprint
		return nil
	})
	if err != nil {
		_ = audit("failed")
		if errors.Is(err, fastcert.ErrPreconditionFailed) {
			err = fastcert.ErrConflict
		}
		writeError(w, err)
		return
	}
	if err = audit("succeeded"); err != nil {
		// Files can already be committed; do not report verified success if recording
		// the outcome failed. Host must reconcile/retry its idempotent callback.
		writeError(w, errors.New("publish outcome audit unavailable"))
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, struct {
		PublishedReceipt
		TargetID    string    `json:"target_id"`
		Node        string    `json:"node"`
		PublishedAt time.Time `json:"published_at"`
	}{result, target.ID, target.Node, time.Now().UTC()})
}

func validPublishedFiles(files []string) bool {
	if len(files) == 0 || len(files) > 64 {
		return false
	}
	seen := make(map[string]bool, len(files))
	for _, name := range files {
		if len(name) > 1024 || name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\\\\:\x00\r\n") || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
