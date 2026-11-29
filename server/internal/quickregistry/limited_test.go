package quickregistry

import (
	"context"
	"errors"
	"testing"
)

func TestLimitedRegister(t *testing.T) {
	key := make([]byte, 32)
	ctx := context.Background()
	registered := 0
	lookup := func(context.Context, []byte) (string, bool, error) {
		return "", false, nil
	}
	count := func(context.Context) (int, error) { return 2, nil }
	register := func(context.Context, []byte) (string, bool, error) {
		registered++
		return "241420740", true, nil
	}
	id, created, err := limitedRegister(ctx, key, 4, lookup, count, register)
	if err != nil || !created || id != "241420740" || registered != 1 {
		t.Fatalf("new enrollment: %q %v %v", id, created, err)
	}
	for _, total := range []int{-1, 4, 40} {
		_, _, err = limitedRegister(ctx, key, 4, lookup, func(context.Context) (int, error) {
			return total, nil
		}, register)
		if !errors.Is(err, ErrPrivateEnrollmentFull) {
			t.Fatalf("total %d accepted: %v", total, err)
		}
	}
	if registered != 1 {
		t.Fatal("capacity failure wrote to database")
	}
	calls := 0
	id, created, err = limitedRegister(ctx, key, 4, func(context.Context, []byte) (string, bool, error) {
		return "241420740", true, nil
	}, func(context.Context) (int, error) {
		calls++
		return 4, nil
	}, register)
	if err != nil || created || id != "241420740" || calls != 0 {
		t.Fatalf("existing registration denied by capacity: %q %v %v", id, created, err)
	}
	for _, failed := range []struct {
		lookupErr error
		countErr  error
	}{
		{lookupErr: errors.New("revoked")},
		{countErr: errors.New("database unavailable")},
	} {
		_, _, err = limitedRegister(ctx, key, 4, func(context.Context, []byte) (string, bool, error) {
			return "", false, failed.lookupErr
		}, func(context.Context) (int, error) {
			return 0, failed.countErr
		}, register)
		if err == nil {
			t.Fatal("database failure allowed registration")
		}
	}
	if registered != 1 {
		t.Fatal("failure path created a device")
	}
}
