package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/jsonx"
)

// ErrCommitPending means FileStore has made (or cannot rule out having made)
// a durable commit decision, but could not complete recovery. Re-read through
// the store to reconcile state; do not treat this error as a rolled-back
// transaction or repeat an external side effect based on it.
var ErrCommitPending = errors.New("fastcert: file store commit pending recovery")

const maxFileEnvelopeBytes = 16 << 20

type fileEnvelope struct {
	Collection  string `json:"collection"`
	ID          string `json:"id"`
	UpdatedAtMS int64  `json:"updated_at_ms"`
	Revision    uint64 `json:"revision"`
	Encrypted   bool   `json:"encrypted,omitempty"`
	Ciphertext  string `json:"ciphertext,omitempty"`
	Plaintext   []byte `json:"plaintext,omitempty"`
}

// FileStore is a durable local filesystem Store. The root and all writers
// must be operator-controlled. Multi-record commits use a durable redo
// journal; every normal operation recovers a pending commit before observing
// data. Older binaries do not understand the journal and must not co-open
// or downgrade a store with pending recovery.
type FileStore struct {
	dir         string
	roots       fsx.Roots
	sealer      Sealer
	readOnly    bool
	journalStep func(string) error // deterministic interruption seam
}

var _ Store = (*FileStore)(nil)

// NewFileStore initializes a local store. Existing record layout and
// collection/id-bound envelope AAD remain unchanged.
func NewFileStore(dir string, sealer Sealer) (*FileStore, error) {
	return openFileStore(dir, sealer, false)
}

// NewReadOnlyFileStore opens an existing initialized store for diagnosis.
// It never creates files or replays a pending journal. A pending transaction
// is reported as ErrCommitPending and all mutation attempts are forbidden.
func NewReadOnlyFileStore(dir string, sealer Sealer) (*FileStore, error) {
	return openFileStore(dir, sealer, true)
}

func openFileStore(dir string, sealer Sealer, readOnly bool) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: store directory is required", ErrValidation)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if !readOnly {
		if err = os.MkdirAll(abs, 0700); err != nil {
			return nil, err
		}
	}
	roots, err := fsx.NewRoots([]string{abs})
	if err != nil {
		return nil, err
	}
	root, err := roots.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || !fsx.PermissionsAllow(info.Mode(), fsx.OperatorManaged) {
		return nil, fs.ErrPermission
	}
	return &FileStore{dir: abs, roots: roots, sealer: sealer, readOnly: readOnly}, nil
}

func fileStoreAAD(collection, id string) []byte {
	return fmt.Appendf(nil, "fastcert_file/%d:%s/%s", len(collection), collection, id)
}
func encodeRecordFilename(id string) string        { return hex.EncodeToString([]byte(id)) + ".json" }
func encodeCollectionDir(collection string) string { return hex.EncodeToString([]byte(collection)) }
func recordRelative(collection, id string) (string, error) {
	if collection == "" || id == "" || len(encodeRecordFilename(id)) > 255 || len(encodeCollectionDir(collection)) > 255 {
		return "", fmt.Errorf("%w: invalid store collection or id", ErrValidation)
	}
	return filepath.Join(encodeCollectionDir(collection), encodeRecordFilename(id)), nil
}

func (s *FileStore) locked(ctx context.Context, fn func(*os.Root) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := s.roots.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// Keep the existing separate lock identity; the HTTPS owner may already
	// hold a directory-inode lock on the state root.
	const lockName = ".fastcert.lock"
	checkLock := func(allowMissing bool) error {
		info, err := root.Lstat(lockName)
		if errors.Is(err, fs.ErrNotExist) && allowMissing {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || !fsx.PermissionsAllow(info.Mode(), fsx.OwnerOnly) {
			return fs.ErrPermission
		}
		return nil
	}
	if err := checkLock(!s.readOnly); err != nil {
		return err
	}
	lock, err := fsx.AcquireLockContext(ctx, filepath.Join(s.dir, lockName), 10*time.Millisecond)
	if err != nil {
		return err
	}
	defer lock.Release()
	if err := checkLock(false); err != nil {
		return err
	}
	// Ensure the pinned root is still the directory guarded by this lock.
	again, err := s.roots.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	a, e1 := again.Stat(".")
	b, e2 := root.Stat(".")
	_ = again.Close()
	if e1 != nil || e2 != nil || !os.SameFile(a, b) {
		return fs.ErrPermission
	}
	if err := s.recoverJournal(root); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(root)
}

func envelopeFromBytes(raw []byte, collection, id string) (fileEnvelope, error) {
	var env fileEnvelope
	err := jsonx.DecodeBytes(raw, maxFileEnvelopeBytes, &env, jsonx.Options{RequireObject: true, RejectNull: true, DuplicateKeys: jsonx.StructFold, DisallowUnknownFields: true})
	if err != nil || env.Collection != collection || env.ID != id || env.Revision == 0 ||
		(env.Encrypted && (env.Ciphertext == "" || len(env.Plaintext) > 0)) || (!env.Encrypted && env.Ciphertext != "") {
		return fileEnvelope{}, errors.New("fastcert: invalid store record envelope")
	}
	return env, nil
}

func (s *FileStore) readEnvelope(root *os.Root, collection, id string) (fileEnvelope, []byte, error) {
	path, err := recordRelative(collection, id)
	if err != nil {
		return fileEnvelope{}, nil, err
	}
	raw, err := fsx.ReadRegularAt(root, path, fsx.ReadPolicy{MaxBytes: maxFileEnvelopeBytes, Permissions: fsx.OwnerOnly, RequireNonEmpty: true})
	if errors.Is(err, fs.ErrNotExist) {
		return fileEnvelope{}, nil, ErrNotFound
	}
	if err != nil {
		return fileEnvelope{}, nil, err
	}
	env, err := envelopeFromBytes(raw, collection, id)
	return env, raw, err
}

type storeCause struct {
	message string
	cause   error
}

func (e storeCause) Error() string { return e.message }
func (e storeCause) Unwrap() error { return e.cause }
func (s *FileStore) decodeRecord(env fileEnvelope) (Record, error) {
	var data []byte
	if env.Encrypted {
		if s.sealer == nil {
			return Record{}, errors.New("fastcert: encrypted file store record requires a Sealer")
		}
		plain, err := s.sealer.Open(env.Ciphertext, fileStoreAAD(env.Collection, env.ID))
		if err != nil {
			return Record{}, storeCause{"fastcert: decrypt record failed", err}
		}
		data = plain
	} else {
		data = append([]byte(nil), env.Plaintext...)
	}
	return Record{Collection: env.Collection, ID: env.ID, Data: data, UpdatedAt: time.UnixMilli(env.UpdatedAtMS).UTC(), Revision: env.Revision}, nil
}
func (s *FileStore) encodeRecord(r Record) ([]byte, error) {
	env := fileEnvelope{Collection: r.Collection, ID: r.ID, UpdatedAtMS: r.UpdatedAt.UnixMilli(), Revision: r.Revision}
	if s.sealer != nil {
		ct, err := s.sealer.Seal(r.Data, fileStoreAAD(r.Collection, r.ID))
		if err != nil {
			return nil, storeCause{"fastcert: encrypt record failed", err}
		}
		if ct == "" {
			return nil, errors.New("fastcert: empty sealed record")
		}
		env.Encrypted, env.Ciphertext = true, ct
	} else {
		env.Plaintext = r.Data
	}
	raw, err := json.Marshal(env)
	if err == nil && len(raw) > maxFileEnvelopeBytes {
		return nil, fmt.Errorf("%w: file record too large", ErrValidation)
	}
	return raw, err
}

func (s *FileStore) eachEnvelope(root *os.Root, collection string, fn func(fileEnvelope) error) error {
	if collection == "" || len(encodeCollectionDir(collection)) > 255 {
		return fmt.Errorf("%w: invalid collection", ErrValidation)
	}
	name := encodeCollectionDir(collection)
	st, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.IsDir() || !fsx.PermissionsAllow(st.Mode(), fsx.OperatorManaged) {
		return fs.ErrPermission
	}
	entries, err := fs.ReadDir(root.FS(), name)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".json" {
			continue
		}
		id, err := hex.DecodeString(e.Name()[:len(e.Name())-5])
		if err != nil || encodeRecordFilename(string(id)) != e.Name() {
			return errors.New("fastcert: invalid store record filename")
		}
		env, _, err := s.readEnvelope(root, collection, string(id))
		if err != nil {
			return err
		}
		if err := fn(env); err != nil {
			return err
		}
	}
	return nil
}
func (s *FileStore) get(root *os.Root, collection, id string) (Record, error) {
	env, _, err := s.readEnvelope(root, collection, id)
	if err != nil {
		return Record{}, err
	}
	return s.decodeRecord(env)
}
func (s *FileStore) list(root *os.Root, collection string) ([]Record, error) {
	out := make([]Record, 0)
	err := s.eachEnvelope(root, collection, func(env fileEnvelope) error {
		r, err := s.decodeRecord(env)
		if err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (s *FileStore) meta(root *os.Root, collection string) ([]RecordMeta, error) {
	out := make([]RecordMeta, 0)
	err := s.eachEnvelope(root, collection, func(e fileEnvelope) error {
		out = append(out, RecordMeta{Collection: e.Collection, ID: e.ID, UpdatedAt: time.UnixMilli(e.UpdatedAtMS).UTC(), Revision: e.Revision})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (s *FileStore) Get(ctx context.Context, collection, id string) (r Record, e error) {
	e = s.locked(ctx, func(root *os.Root) error { r, e = s.get(root, collection, id); return e })
	return
}

// GetMany reads only the requested records under one directory lock, after
// journal recovery. Missing records are omitted.
func (s *FileStore) GetMany(ctx context.Context, collection string, ids []string) (out []Record, err error) {
	err = s.locked(ctx, func(root *os.Root) error {
		var e error
		out, e = collectBatch(ctx, ids, func(id string) (Record, error) { return s.get(root, collection, id) })
		return e
	})
	return
}

func (s *FileStore) List(ctx context.Context, collection string) (r []Record, e error) {
	e = s.locked(ctx, func(root *os.Root) error { r, e = s.list(root, collection); return e })
	return
}
func (s *FileStore) ListMeta(ctx context.Context, collection string) (r []RecordMeta, e error) {
	e = s.locked(ctx, func(root *os.Root) error { r, e = s.meta(root, collection); return e })
	return
}
func (s *FileStore) Put(ctx context.Context, collection, id string, data []byte) error {
	return s.WithTx(ctx, func(tx Tx) error { return tx.Put(ctx, collection, id, data) })
}
func (s *FileStore) Delete(ctx context.Context, collection, id string) error {
	return s.WithTx(ctx, func(tx Tx) error { return tx.Delete(ctx, collection, id) })
}
func (s *FileStore) WithTx(ctx context.Context, fn func(Tx) error) error {
	return s.locked(ctx, func(root *os.Root) error {
		t := &fileTx{store: s, root: root, pending: make(map[fileRecordKey]filePendingOp)}
		if err := fn(t); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.commitJournal(ctx, root, t.pending)
	})
}

type fileRecordKey struct{ collection, id string }
type filePendingOp struct {
	deleted  bool
	record   Record
	previous string
}
type fileTx struct {
	store   *FileStore
	root    *os.Root
	pending map[fileRecordKey]filePendingOp
}

func (t *fileTx) Fence(ctx context.Context, key string) error {
	sum := sha256.Sum256([]byte(key))
	return t.Put(ctx, CollFences, hex.EncodeToString(sum[:1]), []byte(base64.RawURLEncoding.EncodeToString(sum[:8])))
}
func (t *fileTx) Get(ctx context.Context, collection, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if op, ok := t.pending[fileRecordKey{collection, id}]; ok {
		if op.deleted {
			return Record{}, ErrNotFound
		}
		r := op.record
		r.Data = append([]byte(nil), r.Data...)
		return r, nil
	}
	return t.store.get(t.root, collection, id)
}
func (t *fileTx) previous(collection, id string) (filePendingOp, error) {
	if op, ok := t.pending[fileRecordKey{collection, id}]; ok {
		return op, nil
	}
	env, raw, err := t.store.readEnvelope(t.root, collection, id)
	if errors.Is(err, ErrNotFound) {
		return filePendingOp{deleted: true}, nil
	}
	if err != nil {
		return filePendingOp{}, err
	}
	// Applying a replacement or deletion to undecryptable/corrupt data is not
	// an ordinary update. Fail rather than silently reinitialize its revision.
	r, err := t.store.decodeRecord(env)
	if err != nil {
		return filePendingOp{}, err
	}
	return filePendingOp{record: r, previous: digestBytes(raw)}, nil
}
func (t *fileTx) Put(ctx context.Context, collection, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.store.readOnly {
		return ErrForbidden
	}
	op, err := t.previous(collection, id)
	if err != nil {
		return err
	}
	var rev uint64 = 1
	if !op.deleted {
		if op.record.Revision == math.MaxUint64 {
			return ErrConflict
		}
		rev = op.record.Revision + 1
	}
	op.deleted = false
	op.record = Record{Collection: collection, ID: id, Data: append([]byte(nil), data...), Revision: rev, UpdatedAt: time.Now().UTC().Truncate(time.Millisecond)}
	t.pending[fileRecordKey{collection, id}] = op
	return nil
}
func (t *fileTx) Delete(ctx context.Context, collection, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.store.readOnly {
		return ErrForbidden
	}
	op, err := t.previous(collection, id)
	if err != nil {
		return err
	}
	op.deleted = true
	op.record = Record{}
	key := fileRecordKey{collection, id}
	if op.previous == "" {
		delete(t.pending, key)
	} else {
		t.pending[key] = op
	}
	return nil
}
func (t *fileTx) List(ctx context.Context, collection string) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := t.store.list(t.root, collection)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]Record, len(base))
	for _, r := range base {
		merged[r.ID] = r
	}
	for k, op := range t.pending {
		if k.collection == collection {
			if op.deleted {
				delete(merged, k.id)
			} else {
				r := op.record
				r.Data = append([]byte(nil), r.Data...)
				merged[k.id] = r
			}
		}
	}
	out := make([]Record, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (t *fileTx) ListMeta(ctx context.Context, collection string) ([]RecordMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := t.store.meta(t.root, collection)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]RecordMeta, len(base))
	for _, r := range base {
		merged[r.ID] = r
	}
	for k, op := range t.pending {
		if k.collection == collection {
			if op.deleted {
				delete(merged, k.id)
			} else {
				r := op.record
				merged[k.id] = RecordMeta{Collection: r.Collection, ID: r.ID, UpdatedAt: r.UpdatedAt, Revision: r.Revision}
			}
		}
	}
	out := make([]RecordMeta, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (t *fileTx) WithTx(ctx context.Context, fn func(Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(t)
}
