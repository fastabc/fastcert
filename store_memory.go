package fastcert

import (
	"context"
	"maps"
	"sort"
	"sync"
	"time"
)

// MemoryStore is a thread-safe, transactional in-memory Store intended for tests
// and ephemeral single-process deployments.
type MemoryStore struct {
	mu      sync.Mutex
	data    map[string]map[string]Record
	revSeq  uint64
	nowFunc func() time.Time
}

var _ Store = (*MemoryStore)(nil)

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		data:    make(map[string]map[string]Record),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

func (s *MemoryStore) getLocked(collection, id string) (Record, error) {
	col, ok := s.data[collection]
	if !ok {
		return Record{}, ErrNotFound
	}
	rec, ok := col[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	rec.Data = append([]byte(nil), rec.Data...)
	return rec, nil
}

func (s *MemoryStore) putLocked(collection, id string, data []byte) {
	col, ok := s.data[collection]
	if !ok {
		col = make(map[string]Record)
		s.data[collection] = col
	}
	s.revSeq++
	col[id] = Record{
		Collection: collection,
		ID:         id,
		Data:       append([]byte(nil), data...),
		UpdatedAt:  s.nowFunc(),
		Revision:   s.revSeq,
	}
}

func (s *MemoryStore) deleteLocked(collection, id string) {
	if col, ok := s.data[collection]; ok {
		delete(col, id)
	}
}

func (s *MemoryStore) listLocked(collection string) []Record {
	col := s.data[collection]
	out := make([]Record, 0, len(col))
	for _, rec := range col {
		cp := rec
		cp.Data = append([]byte(nil), rec.Data...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *MemoryStore) listMetaLocked(collection string) []RecordMeta {
	col := s.data[collection]
	out := make([]RecordMeta, 0, len(col))
	for _, rec := range col {
		out = append(out, RecordMeta{
			Collection: rec.Collection,
			ID:         rec.ID,
			UpdatedAt:  rec.UpdatedAt,
			Revision:   rec.Revision,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *MemoryStore) Get(ctx context.Context, collection, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked(collection, id)
}

// GetMany returns the requested existing records under one read boundary.
func (s *MemoryStore) GetMany(ctx context.Context, collection string, ids []string) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return collectBatch(ctx, ids, func(id string) (Record, error) { return s.getLocked(collection, id) })
}

func (s *MemoryStore) Put(ctx context.Context, collection, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putLocked(collection, id, data)
	return nil
}

func (s *MemoryStore) Delete(ctx context.Context, collection, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteLocked(collection, id)
	return nil
}

func (s *MemoryStore) List(ctx context.Context, collection string) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked(collection), nil
}

func (s *MemoryStore) ListMeta(ctx context.Context, collection string) ([]RecordMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listMetaLocked(collection), nil
}

// WithTx executes fn against a staged copy of the store and commits atomically
// only when fn returns nil.
func (s *MemoryStore) WithTx(ctx context.Context, fn func(tx Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	staged := make(map[string]map[string]Record, len(s.data))
	for col, entries := range s.data {
		staged[col] = maps.Clone(entries)
	}
	tx := &memoryTx{
		data:    staged,
		revSeq:  s.revSeq,
		nowFunc: s.nowFunc,
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.data = tx.data
	s.revSeq = tx.revSeq
	return nil
}

type memoryTx struct {
	data    map[string]map[string]Record
	revSeq  uint64
	nowFunc func() time.Time
}

func (t *memoryTx) Fence(ctx context.Context, _ string) error {
	return ctx.Err()
}

func (t *memoryTx) Get(ctx context.Context, collection, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	col, ok := t.data[collection]
	if !ok {
		return Record{}, ErrNotFound
	}
	rec, ok := col[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	rec.Data = append([]byte(nil), rec.Data...)
	return rec, nil
}

func (t *memoryTx) Put(ctx context.Context, collection, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	col, ok := t.data[collection]
	if !ok {
		col = make(map[string]Record)
		t.data[collection] = col
	}
	t.revSeq++
	col[id] = Record{
		Collection: collection,
		ID:         id,
		Data:       append([]byte(nil), data...),
		UpdatedAt:  t.nowFunc(),
		Revision:   t.revSeq,
	}
	return nil
}

func (t *memoryTx) Delete(ctx context.Context, collection, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if col, ok := t.data[collection]; ok {
		delete(col, id)
	}
	return nil
}

func (t *memoryTx) List(ctx context.Context, collection string) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	col := t.data[collection]
	out := make([]Record, 0, len(col))
	for _, rec := range col {
		cp := rec
		cp.Data = append([]byte(nil), rec.Data...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *memoryTx) ListMeta(ctx context.Context, collection string) ([]RecordMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	col := t.data[collection]
	out := make([]RecordMeta, 0, len(col))
	for _, rec := range col {
		out = append(out, RecordMeta{
			Collection: rec.Collection,
			ID:         rec.ID,
			UpdatedAt:  rec.UpdatedAt,
			Revision:   rec.Revision,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *memoryTx) WithTx(ctx context.Context, fn func(tx Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(t)
}
