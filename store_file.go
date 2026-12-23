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
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/fastabc/fastkit/fsx"
)

type fileEnvelope struct {
	Collection  string `json:"collection"`
	ID          string `json:"id"`
	UpdatedAtMS int64  `json:"updated_at_ms"`
	Revision    uint64 `json:"revision"`
	Encrypted   bool   `json:"encrypted,omitempty"`
	Ciphertext  string `json:"ciphertext,omitempty"`
	Plaintext   []byte `json:"plaintext,omitempty"`
}

// FileStore is a durable local filesystem Store using 0700 directories, atomic
// fsynced writes, cross-process file locking via fastkit/fsx, and optional Sealer encryption.
type FileStore struct {
	dir    string
	roots  fsx.Roots
	sealer Sealer
	mu     sync.Mutex
}

var _ Store = (*FileStore)(nil)

// NewFileStore initializes a FileStore rooted at dir. When sealer is non-nil,
// record payloads are encrypted at rest with collection/id-bound AAD.
func NewFileStore(dir string, sealer Sealer) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: store directory is required", ErrValidation)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	roots, err := fsx.NewRoots([]string{dir})
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return &FileStore{
		dir:    abs,
		roots:  roots,
		sealer: sealer,
	}, nil
}

func fileStoreAAD(collection, id string) []byte {
	return fmt.Appendf(nil, "fastcert_file/%d:%s/%s", len(collection), collection, id)
}

func encodeRecordFilename(id string) string {
	return hex.EncodeToString([]byte(id)) + ".json"
}

func encodeCollectionDir(collection string) string {
	return hex.EncodeToString([]byte(collection))
}

func (s *FileStore) lockPath() string {
	return filepath.Join(s.dir, ".fastcert.lock")
}

func (s *FileStore) acquireLock(ctx context.Context) (*fsx.Lock, error) {
	return fsx.AcquireLockContext(ctx, s.lockPath(), 10*time.Millisecond)
}

func (s *FileStore) recordPath(collection, id string) (string, error) {
	if collection == "" || id == "" {
		return "", fmt.Errorf("%w: collection and id must be non-empty", ErrValidation)
	}
	p := filepath.Join(s.dir, encodeCollectionDir(collection), encodeRecordFilename(id))
	return s.roots.Check(p)
}

func (s *FileStore) readEnvelope(collection, id string) (fileEnvelope, error) {
	p, err := s.recordPath(collection, id)
	if err != nil {
		return fileEnvelope{}, err
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return fileEnvelope{}, ErrNotFound
	}
	if err != nil {
		return fileEnvelope{}, err
	}
	var env fileEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fileEnvelope{}, fmt.Errorf("fastcert: decode store record: %w", err)
	}
	return env, nil
}

func (s *FileStore) decodeRecord(env fileEnvelope) (Record, error) {
	var data []byte
	if env.Encrypted {
		if s.sealer == nil {
			return Record{}, errors.New("fastcert: encrypted file store record requires a Sealer")
		}
		plain, err := s.sealer.Open(env.Ciphertext, fileStoreAAD(env.Collection, env.ID))
		if err != nil {
			return Record{}, fmt.Errorf("fastcert: decrypt record %s/%s: %w", env.Collection, env.ID, err)
		}
		data = plain
	} else {
		data = append([]byte(nil), env.Plaintext...)
	}
	return Record{
		Collection: env.Collection,
		ID:         env.ID,
		Data:       data,
		UpdatedAt:  time.UnixMilli(env.UpdatedAtMS).UTC(),
		Revision:   env.Revision,
	}, nil
}

func (s *FileStore) writeRecord(collection, id string, data []byte, prevRev uint64) (uint64, error) {
	colDir := filepath.Join(s.dir, encodeCollectionDir(collection))
	checkedCol, err := s.roots.Check(colDir)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(checkedCol, 0o700); err != nil {
		return 0, err
	}
	p, err := s.recordPath(collection, id)
	if err != nil {
		return 0, err
	}
	rev := prevRev + 1
	env := fileEnvelope{
		Collection:  collection,
		ID:          id,
		UpdatedAtMS: time.Now().UTC().UnixMilli(),
		Revision:    rev,
	}
	if s.sealer != nil {
		ct, err := s.sealer.Seal(data, fileStoreAAD(collection, id))
		if err != nil {
			return 0, fmt.Errorf("fastcert: encrypt record %s/%s: %w", collection, id, err)
		}
		env.Encrypted = true
		env.Ciphertext = ct
	} else {
		env.Plaintext = data
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	if _, err := fsx.WriteFileAtomicWithOptions(p, raw, fsx.WriteOptions{
		Perm:     0o600,
		SyncFile: true,
		SyncDir:  true,
	}); err != nil {
		return 0, err
	}
	return rev, nil
}

func (s *FileStore) readMeta(collection string) ([]RecordMeta, error) {
	colDir := filepath.Join(s.dir, encodeCollectionDir(collection))
	checkedCol, err := s.roots.Check(colDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(checkedCol)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	meta := make([]RecordMeta, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(checkedCol, e.Name()))
		if err != nil {
			return nil, err
		}
		// Unmarshal only header metadata so encrypted records are never decrypted here.
		var hdr struct {
			Collection  string `json:"collection"`
			ID          string `json:"id"`
			UpdatedAtMS int64  `json:"updated_at_ms"`
			Revision    uint64 `json:"revision"`
		}
		if err := json.Unmarshal(raw, &hdr); err != nil {
			return nil, fmt.Errorf("fastcert: decode store meta: %w", err)
		}
		meta = append(meta, RecordMeta{
			Collection: hdr.Collection,
			ID:         hdr.ID,
			UpdatedAt:  time.UnixMilli(hdr.UpdatedAtMS).UTC(),
			Revision:   hdr.Revision,
		})
	}
	sort.Slice(meta, func(i, j int) bool { return meta[i].ID < meta[j].ID })
	return meta, nil
}

func (s *FileStore) Get(ctx context.Context, collection, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.acquireLock(ctx)
	if err != nil {
		return Record{}, err
	}
	defer func() { _ = lock.Release() }()
	env, err := s.readEnvelope(collection, id)
	if err != nil {
		return Record{}, err
	}
	return s.decodeRecord(env)
}

func (s *FileStore) Put(ctx context.Context, collection, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.acquireLock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	var prevRev uint64
	if env, err := s.readEnvelope(collection, id); err == nil {
		prevRev = env.Revision
	}
	_, err = s.writeRecord(collection, id, data, prevRev)
	return err
}

func (s *FileStore) Delete(ctx context.Context, collection, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.acquireLock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	p, err := s.recordPath(collection, id)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (s *FileStore) List(ctx context.Context, collection string) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.acquireLock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Release() }()
	return s.listUnlocked(collection)
}

func (s *FileStore) listUnlocked(collection string) ([]Record, error) {
	meta, err := s.readMeta(collection)
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(meta))
	for _, m := range meta {
		env, err := s.readEnvelope(collection, m.ID)
		if err != nil {
			return nil, err
		}
		rec, err := s.decodeRecord(env)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *FileStore) ListMeta(ctx context.Context, collection string) ([]RecordMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.acquireLock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Release() }()
	return s.readMeta(collection)
}

// WithTx serializes transactions with an exclusive cross-process file lock and
// buffers mutations until fn succeeds.
func (s *FileStore) WithTx(ctx context.Context, fn func(tx Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.acquireLock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	tx := &fileTx{
		store:   s,
		pending: make(map[fileRecordKey]filePendingOp),
	}
	if err := fn(tx); err != nil {
		return err
	}
	for k, op := range tx.pending {
		if op.deleted {
			p, err := s.recordPath(k.collection, k.id)
			if err != nil {
				return err
			}
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			continue
		}
		var prevRev uint64
		if env, err := s.readEnvelope(k.collection, k.id); err == nil {
			prevRev = env.Revision
		}
		if _, err := s.writeRecord(k.collection, k.id, op.data, prevRev); err != nil {
			return err
		}
	}
	return nil
}

type fileRecordKey struct {
	collection string
	id         string
}

type filePendingOp struct {
	deleted bool
	data    []byte
	rev     uint64
}

type fileTx struct {
	store   *FileStore
	pending map[fileRecordKey]filePendingOp
}

func (t *fileTx) Fence(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(key))
	bucket := hex.EncodeToString(sum[:1])
	marker := base64.RawURLEncoding.EncodeToString(sum[:8])
	return t.Put(ctx, CollFences, bucket, []byte(marker))
}

func (t *fileTx) Get(ctx context.Context, collection, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	k := fileRecordKey{collection: collection, id: id}
	if op, ok := t.pending[k]; ok {
		if op.deleted {
			return Record{}, ErrNotFound
		}
		return Record{
			Collection: collection,
			ID:         id,
			Data:       append([]byte(nil), op.data...),
			UpdatedAt:  time.Now().UTC(),
			Revision:   op.rev,
		}, nil
	}
	env, err := t.store.readEnvelope(collection, id)
	if err != nil {
		return Record{}, err
	}
	return t.store.decodeRecord(env)
}

func (t *fileTx) Put(ctx context.Context, collection, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	k := fileRecordKey{collection: collection, id: id}
	var rev uint64
	if op, ok := t.pending[k]; ok {
		rev = op.rev + 1
	} else if env, err := t.store.readEnvelope(collection, id); err == nil {
		rev = env.Revision + 1
	} else {
		rev = 1
	}
	t.pending[k] = filePendingOp{
		data: append([]byte(nil), data...),
		rev:  rev,
	}
	return nil
}

func (t *fileTx) Delete(ctx context.Context, collection, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.pending[fileRecordKey{collection: collection, id: id}] = filePendingOp{deleted: true}
	return nil
}

func (t *fileTx) List(ctx context.Context, collection string) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := t.store.listUnlocked(collection)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]Record, len(base))
	for _, r := range base {
		merged[r.ID] = r
	}
	for k, op := range t.pending {
		if k.collection != collection {
			continue
		}
		if op.deleted {
			delete(merged, k.id)
			continue
		}
		merged[k.id] = Record{
			Collection: collection,
			ID:         k.id,
			Data:       append([]byte(nil), op.data...),
			UpdatedAt:  time.Now().UTC(),
			Revision:   op.rev,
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
	recs, err := t.List(ctx, collection)
	if err != nil {
		return nil, err
	}
	out := make([]RecordMeta, 0, len(recs))
	for _, r := range recs {
		out = append(out, RecordMeta{
			Collection: r.Collection,
			ID:         r.ID,
			UpdatedAt:  r.UpdatedAt,
			Revision:   r.Revision,
		})
	}
	return out, nil
}

func (t *fileTx) WithTx(ctx context.Context, fn func(tx Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(t)
}
