package audit

import (
	"context"
	"sync"
)

const recordedAnchors = 32

// RecordingSink forwards anchors to another Sink and remembers the newest
// ones it published successfully, so a process can show what it published.
type RecordingSink struct {
	next Sink

	mu   sync.Mutex
	kept []Anchor
}

// NewRecordingSink wraps next (which may be nil).
func NewRecordingSink(next Sink) *RecordingSink { return &RecordingSink{next: next} }

// Publish calls the wrapped sink and records the anchor only if that succeeds.
func (r *RecordingSink) Publish(ctx context.Context, a Anchor) error {
	if r.next != nil {
		if err := r.next.Publish(ctx, a); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kept = append(r.kept, a)
	if len(r.kept) > recordedAnchors {
		r.kept = append([]Anchor(nil), r.kept[len(r.kept)-recordedAnchors:]...)
	}
	return nil
}

// Anchors returns a copy of the recorded anchors, oldest first.
func (r *RecordingSink) Anchors() []Anchor {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Anchor(nil), r.kept...)
}
