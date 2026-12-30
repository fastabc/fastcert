package httpapi

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/pagex"
)

// Certificate and operation lists share the c_<offset> cursor and limits.
func parseCursorPage(q url.Values) (offset, limit int, err error) {
	page, err := pagex.ParseValues(q, pagex.Policy{Modes: pagex.ModeCursor, DefaultLimit: 50, MaxLimit: 200})
	if err != nil {
		return 0, 0, fastcert.ErrValidation
	}
	if page.Cursor != "" {
		raw, ok := strings.CutPrefix(page.Cursor, "c_")
		offset, err = strconv.Atoi(raw)
		if !ok || err != nil || offset < 0 {
			return 0, 0, fastcert.ErrValidation
		}
	}
	return offset, page.Limit, nil
}

func offsetPage[T any](items []T, offset, limit int) pagex.Page[T] {
	total := len(items)
	start := min(offset, total)
	end := start + min(limit, total-start)
	page := pagex.NewPage(items[start:end])
	page.Total, page.Limit = total, limit
	if end < total {
		page.NextCursor = "c_" + strconv.Itoa(end)
	}
	return page
}
