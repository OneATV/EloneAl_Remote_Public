// Package quickregistry persists public identities for one-time support.
// Public IDs are routing handles; they do not authorize a remote session.
package quickregistry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/go-sql-driver/mysql"

	"elonealremote/server/internal/deviceid"
)

var ErrRevoked = errors.New("device identity revoked")
var ErrExpired = errors.New("temporary device ID expired")

type Store struct {
	DB *sql.DB
}

// Register reserves an ID for the public key. Repeating the same key returns
// its original ID. Unique DB indexes arbitrate races and ID collisions.
// The caller must verify a fresh proof-of-possession BEFORE calling Register.
func (s *Store) Register(ctx context.Context, key []byte) (string, bool, error) {
	if len(key) != 32 {
		return "", false, errors.New("invalid identity public key length")
	}
	if s == nil || s.DB == nil {
		return "", false, errors.New("database unavailable")
	}

	if id, found, err := s.existing(ctx, key); err != nil || found {
		return id, false, err
	}

	for i := 0; i < 32; i++ {
		id, err := deviceid.Generate()
		if err != nil {
			return "", false, err
		}

		_, err = s.DB.ExecContext(ctx,
			"INSERT INTO quick_devices (public_device_id, identity_public_key) VALUES (?, ?)",
			id, key,
		)
		if err == nil {
			return id, true, nil
		}
		var sqlError *mysql.MySQLError
		if !errors.As(err, &sqlError) || sqlError.Number != 1062 {
			return "", false, fmt.Errorf("reserve device ID: %w", err)
		}
		// Either the generated ID or the public key collided. Resolve the
		// race through the unique public-key lookup; never reassign IDs.
		if foundID, found, lookupErr := s.existing(ctx, key); lookupErr != nil || found {
			return foundID, false, lookupErr
		}
	}
	return "", false, errors.New("could not reserve a unique device ID")
}

// RegisterTemporary reserves a Host ID expiring 24 hours after first enrollment.
// The expiry is stored at initial registration; previously issued IDs keep
// their existing expiration date and repeat registrations do not extend it.
// Repeating the same identity does not prolong its validity.
func (s *Store) RegisterTemporary(ctx context.Context, key []byte) (string, bool, error) {
    if len(key)!=32 || s==nil || s.DB==nil {return "",false,errors.New("invalid temporary identity")}
    if id,found,err:=s.existing(ctx,key);err!=nil || found {return id,false,err}
    for i:=0;i<32;i++ {
        id,err:=deviceid.Generate()
        if err!=nil{return "",false,err}
        _,err=s.DB.ExecContext(ctx,
            "INSERT INTO quick_devices (public_device_id, identity_public_key, expires_at) VALUES (?, ?, UTC_TIMESTAMP(6) + INTERVAL 24 HOUR)",id,key)
        if err==nil{return id,true,nil}
        var sqlError *mysql.MySQLError
        if !errors.As(err,&sqlError)||sqlError.Number!=1062 {
            return "",false,fmt.Errorf("reserve temporary ID: %w",err)
        }
        if prev,found,lookupErr:=s.existing(ctx,key);lookupErr!=nil||found{return prev,false,lookupErr}
    }
    return "",false,errors.New("could not reserve temporary device ID")
}

func (s *Store) existing(ctx context.Context, key []byte) (string, bool, error) {
    var id, status string
    var expired bool
    err:=s.DB.QueryRowContext(ctx,
        "SELECT public_device_id, status, (expires_at IS NOT NULL AND expires_at <= UTC_TIMESTAMP(6)) FROM quick_devices WHERE identity_public_key = ?",key,
    ).Scan(&id,&status,&expired)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("look up device identity: %w", err)
	}
	if status != "active" {
		return "", false, ErrRevoked
	}
    if expired {return "",false,ErrExpired}
	return id, true, nil
}

// ActiveID resolves an existing active identity. It never registers a device.
func (s *Store) ActiveID(ctx context.Context, key []byte) (string, error) {
	if len(key) != 32 || s == nil || s.DB == nil {
		return "", errors.New("invalid active identity lookup")
	}
	id, found, err := s.existing(ctx, key)
	if err != nil {
		return "", err
	}
	if !found {
		return "", errors.New("device not registered")
	}
	return id, nil
}
