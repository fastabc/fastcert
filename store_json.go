package fastcert

import (
	"context"
	"encoding/json"
	"errors"
)

func getJSON(ctx context.Context, s ledgerReader, collection, id string, dst any) error {
	rec, err := s.Get(ctx, collection, id)
	if err != nil {
		return err
	}
	return unmarshalJSON(rec.Data, dst)
}

func putJSON(ctx context.Context, s ledgerWriter, collection, id string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Put(ctx, collection, id, raw)
}

func unmarshalJSON(raw []byte, dst any) error {
	if len(raw) == 0 {
		return errors.New("fastcert: empty record payload")
	}
	return json.Unmarshal(raw, dst)
}
