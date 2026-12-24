package fastcert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/jsonx"
)

const (
	journalDir      = ".fastcert-journal"
	committedDir    = "committed"
	journalName     = "manifest.json"
	maxJournalBytes = 64 << 20
)

type journalManifest struct {
	Version int             `json:"version"`
	Records []journalRecord `json:"records"`
}
type journalRecord struct {
	Collection string          `json:"collection"`
	ID         string          `json:"id"`
	Previous   string          `json:"previous_sha256,omitempty"`
	Envelope   json.RawMessage `json:"envelope,omitempty"` // absent means delete
}

func digestBytes(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func (s *FileStore) step(name string) error {
	if s.journalStep != nil {
		return s.journalStep(name)
	}
	return nil
}
func syncDirAt(root *os.Root, name string) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
func ensureStoreDir(root *os.Root, name string) error {
	if err := root.Mkdir(name, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || !fsx.PermissionsAllow(info.Mode(), fsx.OperatorManaged) {
		return fs.ErrPermission
	}
	return syncDirAt(root, ".")
}
func (s *FileStore) commitJournal(ctx context.Context, root *os.Root, pending map[fileRecordKey]filePendingOp) error {
	if len(pending) == 0 {
		return nil
	}
	if s.readOnly {
		return ErrForbidden
	}
	keys := make([]fileRecordKey, 0, len(pending))
	for k := range pending {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].collection != keys[j].collection {
			return keys[i].collection < keys[j].collection
		}
		return keys[i].id < keys[j].id
	})
	manifest := journalManifest{Version: 1, Records: make([]journalRecord, 0, len(keys))}
	// Encrypt and validate every changed row before publishing any decision.
	for _, k := range keys {
		op := pending[k]
		m := journalRecord{Collection: k.collection, ID: k.id, Previous: op.previous}
		if !op.deleted {
			raw, err := s.encodeRecord(op.record)
			if err != nil {
				return err
			}
			// Prove the sealed candidate can actually be decoded before
			// committing; a broken Sealer must not strand a decision.
			env, e := envelopeFromBytes(raw, k.collection, k.id)
			if e != nil {
				return e
			}
			record, e := s.decodeRecord(env)
			if e != nil {
				return e
			}
			if !bytes.Equal(record.Data, op.record.Data) {
				return errors.New("fastcert: sealed candidate failed verification")
			}
			m.Envelope = raw
		}
		manifest.Records = append(manifest.Records, m)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if len(raw) > maxJournalBytes {
		return fmt.Errorf("%w: file transaction too large", ErrValidation)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.step("prepared"); err != nil {
		return err
	}
	if err = ensureStoreDir(root, journalDir); err != nil {
		return err
	}
	journal, err := root.OpenRoot(journalDir)
	if err != nil {
		return err
	}
	defer journal.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = fsx.StageDir(journal, committedDir, []fsx.StagedFileSpec{{Name: journalName, Data: raw, Perm: 0600}}); err != nil {
		// StageDir may have renamed the complete intent before directory
		// sync failed. Never describe a visible decision as a rollback.
		if _, statErr := journal.Lstat(committedDir); !errors.Is(statErr, fs.ErrNotExist) {
			return errors.Join(ErrCommitPending, err)
		}
		return err
	}
	if err = s.step("committed"); err != nil {
		return errors.Join(ErrCommitPending, err)
	}
	if err = s.replay(root, journal); err != nil {
		return errors.Join(ErrCommitPending, err)
	}
	return nil
}

func (s *FileStore) recoverJournal(root *os.Root) error {
	info, err := root.Lstat(journalDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || !fsx.PermissionsAllow(info.Mode(), fsx.OperatorManaged) {
		return fs.ErrPermission
	}
	journal, err := root.OpenRoot(journalDir)
	if err != nil {
		return err
	}
	defer journal.Close()
	_, err = journal.Lstat(committedDir)
	if err == nil {
		if s.readOnly {
			return ErrCommitPending
		}
		// Re-sync the directory if a previous writer got a post-rename
		// synchronization failure, before changing any records.
		if err = syncDirAt(journal, "."); err != nil {
			return errors.Join(ErrCommitPending, err)
		}
		if err = s.replay(root, journal); err != nil {
			return errors.Join(ErrCommitPending, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// A retired-but-not-yet-synced decision is still uncertain. Confirm
	// the rename's durability before discarding any .done generation.
	entries, err := fs.ReadDir(journal.FS(), ".")
	if err != nil {
		return err
	}
	var scratch []string
	for _, e := range entries {
		name := e.Name()
		for _, prefix := range []string{".stage-", ".done-"} {
			if rest, ok := strings.CutPrefix(name, prefix); ok && e.IsDir() && len(rest) == 32 {
				if _, err := hex.DecodeString(rest); err == nil {
					if prefix == ".done-" && s.readOnly {
						return ErrCommitPending
					}
					scratch = append(scratch, name)
				}
			}
		}
	}
	if len(scratch) > 0 && !s.readOnly {
		if err := syncDirAt(journal, "."); err != nil {
			return errors.Join(ErrCommitPending, err)
		}
		for _, name := range scratch {
			_ = journal.RemoveAll(name)
		}
	}

	return nil
}
func (s *FileStore) replay(root, journal *os.Root) error {
	raw, err := fsx.ReadRegularAt(journal, filepath.Join(committedDir, journalName), fsx.ReadPolicy{MaxBytes: maxJournalBytes, Permissions: fsx.OwnerOnly, RequireNonEmpty: true})
	if err != nil {
		return err
	}
	var manifest journalManifest
	if err := jsonx.DecodeBytes(raw, maxJournalBytes, &manifest, jsonx.Options{RequireObject: true, RejectNull: true, DuplicateKeys: jsonx.StructFold, DisallowUnknownFields: true}); err != nil || manifest.Version != 1 || len(manifest.Records) == 0 {
		return errors.New("fastcert: invalid committed journal")
	}
	// Verify every intent and prior/final identity before applying any more
	// rows, including on interrupted recovery. A corrupt or foreign record
	// blocks access instead of being overwritten or silently skipped.
	seen := make(map[fileRecordKey]bool, len(manifest.Records))
	for _, m := range manifest.Records {
		k := fileRecordKey{m.Collection, m.ID}
		if _, err := recordRelative(k.collection, k.id); err != nil || seen[k] {
			return errors.New("fastcert: invalid committed journal record")
		}
		seen[k] = true
		if m.Previous != "" {
			if b, e := hex.DecodeString(m.Previous); e != nil || len(b) != sha256.Size {
				return errors.New("fastcert: invalid committed journal revision")
			}
		}
		if len(m.Envelope) > 0 {
			env, e := envelopeFromBytes(m.Envelope, m.Collection, m.ID)
			if e != nil {
				return e
			}
			if _, e = s.decodeRecord(env); e != nil {
				return e
			}
		} else if m.Previous == "" {
			return errors.New("fastcert: invalid empty deletion intent")
		}
		_, current, e := s.readEnvelope(root, m.Collection, m.ID)
		switch {
		case errors.Is(e, ErrNotFound):
			if len(m.Envelope) > 0 && m.Previous != "" {
				return ErrConflict
			}
		case e != nil:
			return e
		default:
			digest := digestBytes(current)
			if digest != m.Previous && (len(m.Envelope) == 0 || digest != digestBytes(m.Envelope)) {
				return ErrConflict
			}
		}
	}
	for _, m := range manifest.Records {
		name, _ := recordRelative(m.Collection, m.ID)
		collection := filepath.Dir(name)
		if len(m.Envelope) == 0 {
			if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if _, err := root.Lstat(collection); err == nil {
				if err := syncDirAt(root, collection); err != nil {
					return err
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		} else {
			if err := ensureStoreDir(root, collection); err != nil {
				return err
			}
			dir, err := root.OpenRoot(collection)
			if err != nil {
				return err
			}
			err = writeEnvelopeAtomic(dir, filepath.Base(name), m.Envelope)
			_ = dir.Close()
			if err != nil {
				return err
			}
		}
		if err := s.step("record"); err != nil {
			return err
		}
	}
	if err := s.step("applied"); err != nil {
		return err
	}
	nonce, err := cryptox.RandomHex(16)
	if err != nil {
		return err
	}
	done := ".done-" + nonce
	// Only remove a completed decision by atomic rename. Recursive removal
	// of the committed directory itself could leave a torn journal on crash.
	if err := journal.Rename(committedDir, done); err != nil {
		return err
	}
	if err := syncDirAt(journal, "."); err != nil {
		return err
	}
	// Once the decision is durably retired, scratch cleanup is best effort.
	_ = journal.RemoveAll(done)
	return nil
}
func writeEnvelopeAtomic(dir *os.Root, name string, raw []byte) error {
	nonce, err := cryptox.RandomHex(16)
	if err != nil {
		return err
	}
	tmp := ".record-" + nonce
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = dir.Rename(tmp, name); err != nil {
		return err
	}
	return syncDirAt(dir, ".")
}
