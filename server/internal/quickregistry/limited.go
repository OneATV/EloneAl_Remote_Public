package quickregistry

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

var ErrPrivateEnrollmentFull = errors.New("private enrollment device capacity reached")

// LimitedEnrollmentStore bounds the total number of quick-device rows in the
// explicitly enabled single-server private/VPN lab. Revoked rows still count.
// This is not a multi-instance production enrollment/quota mechanism.
type LimitedEnrollmentStore struct {
	store      *Store
	maxDevices int
	mu         sync.Mutex
}

func NewLimitedEnrollmentStore(store *Store, maxDevices int) *LimitedEnrollmentStore {
	return &LimitedEnrollmentStore{store: store, maxDevices: maxDevices}
}

func (s *LimitedEnrollmentStore) RegisterTemporary(ctx context.Context, key []byte) (string, bool, error) {
    if s==nil||s.store==nil||s.store.DB==nil||s.maxDevices<1||len(key)!=32 {
        return "",false,errors.New("invalid private enrollment configuration")
    }
    s.mu.Lock()
    defer s.mu.Unlock()
    return limitedRegister(ctx,key,s.maxDevices,s.store.existing,
        func(ctx context.Context)(int,error){
            var count int
            err:=s.store.DB.QueryRowContext(ctx,"SELECT COUNT(*) FROM quick_devices").Scan(&count)
            if err!=nil{return 0,fmt.Errorf("count quick devices: %w",err)}
            return count,nil
        },s.store.RegisterTemporary)
}

func (s *LimitedEnrollmentStore) Register(ctx context.Context, key []byte) (string, bool, error) {
	if s == nil || s.store == nil || s.store.DB == nil || s.maxDevices < 1 || len(key) != 32 {
		return "", false, errors.New("invalid private enrollment configuration")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return limitedRegister(ctx, key, s.maxDevices, s.store.existing,
		func(ctx context.Context) (int, error) {
			var count int
			err := s.store.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM quick_devices").Scan(&count)
			if err != nil {
				return 0, fmt.Errorf("count quick devices: %w", err)
			}
			return count, nil
		}, s.store.Register)
}

func limitedRegister(ctx context.Context, key []byte, maximum int,
	lookup func(context.Context, []byte) (string, bool, error),
	count func(context.Context) (int, error),
	register func(context.Context, []byte) (string, bool, error),
) (string, bool, error) {
	id, found, err := lookup(ctx, key)
	if err != nil || found {
		return id, false, err
	}
	total, err := count(ctx)
	if err != nil {
		return "", false, err
	}
	if total < 0 || total >= maximum {
		return "", false, ErrPrivateEnrollmentFull
	}
	return register(ctx, key)
}
