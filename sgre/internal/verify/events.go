package verify

import (
	"context"

	"github.com/DannyAn/secguard-clang/internal/db"
)

type locatedEvent struct {
	event *db.SecurityEvent
	loc   *db.Location
}

// eventsAtLine returns persisted events of eventType whose location is exactly
// line in file. It is the common authoritative-fact lookup for type-specific
// verifier checks.
func (v *Verifier) eventsAtLine(ctx context.Context, file *db.File, eventType string, line int) ([]locatedEvent, error) {
	locs, err := v.store.ListLocationsByFile(ctx, file.ID)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*db.Location, len(locs))
	for _, loc := range locs {
		if loc.Line == line {
			byID[loc.ID] = loc
		}
	}
	events, err := v.store.ListEventsByType(ctx, eventType)
	if err != nil {
		return nil, err
	}
	var out []locatedEvent
	for _, event := range events {
		if loc := byID[event.LocationID]; loc != nil {
			out = append(out, locatedEvent{event: event, loc: loc})
		}
	}
	return out, nil
}
