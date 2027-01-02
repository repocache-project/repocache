package packagecache

import (
	"fmt"
	"time"

	cache "github.com/soulteary/httpcache-kit/v4"
	"golang.org/x/sys/unix"
)

// Open exactly one exclusive store per disposable volume. Drain all routes
// before closing this store. Persistent capacity excludes temporary stages.
type store struct {
	disk  cache.ExtendedCache
	stage *budget
	dir   string
	slots chan struct{}
}

type limits struct {
	entries, temporary    int64
	retention             time.Duration
	floor, margin, inodes uint64
}

func openStore(dir string, l limits) (*store, error) {
	if l.entries <= 0 || l.temporary <= 0 || l.retention <= 0 || l.floor == 0 || l.inodes == 0 || l.margin == 0 {
		return nil, fmt.Errorf("positive volume limits required")
	}
	b := &budget{available: l.temporary, limits: l, measure: func() (uint64, uint64, bool) {
		var fs unix.Statfs_t
		if err := unix.Statfs(dir, &fs); err != nil || fs.Frsize <= 0 || fs.Flags&unix.ST_RDONLY != 0 || fs.Files == 0 || fs.Bavail > ^uint64(0)/uint64(fs.Frsize) {
			return 0, 0, false
		}
		return fs.Bavail * uint64(fs.Frsize), fs.Ffree, true
	}}
	if !b.admit() {
		return nil, fmt.Errorf("unsafe initial storage conditions")
	}
	cfg := cache.DefaultCacheConfig().WithMaxSize(l.entries).WithTTL(l.retention)
	cfg.Integrity = cache.IntegritySHA256
	cfg.StagingBudget = b
	disk, err := cache.NewDiskCacheWithConfig(dir, cfg)
	if err != nil {
		return nil, err
	}
	return &store{disk: disk, stage: b, dir: dir, slots: make(chan struct{}, 4)}, nil
}

// Called with the staging lock. Leave the entire staging allowance free in
// addition to the configured floor. Missing observations inhibit new staging.
// This is an admission check, not a reservation against external writers.
func (b *budget) allowed() bool {
	if b.measure == nil {
		b.blocked = true
		return false
	}
	free, inodes, ok := b.measure()
	l := b.limits
	if !ok || inodes <= l.inodes || free <= l.floor || free-l.floor <= uint64(l.temporary) {
		b.blocked = true
	} else if !b.blocked || free-l.floor-uint64(l.temporary) > l.margin {
		b.blocked = false
	}
	return !b.blocked
}

func (b *budget) admit() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.allowed()
}
