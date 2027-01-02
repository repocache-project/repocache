package packagecache

import (
	"context"
	"sync"

	cache "github.com/soulteary/httpcache-kit/v4"
)

// One budget across the handler and the store, including asynchronous fills.
// This limits staged bytes, not filesystem allocation or unrelated writers.
type budget struct {
	mu        sync.Mutex
	available int64
}

type lease struct {
	b      *budget
	held   int64
	closed bool
}

func (b *budget) NewLease(ctx context.Context, _ cache.StageKind) (cache.StagingLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &lease{b: b}, nil
}

func (l *lease) Reserve(n int64) error {
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	if l.closed || n < 0 || n > l.b.available {
		return cache.ErrStagingBudgetExceeded
	}
	l.b.available -= n
	l.held += n
	return nil
}

func (l *lease) Release(n int64) {
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	if n > 0 && n <= l.held {
		l.b.available += n
		l.held -= n
	}
}

func (l *lease) Close() {
	l.b.mu.Lock()
	defer l.b.mu.Unlock()
	l.b.available += l.held
	l.held = 0
	l.closed = true
}
