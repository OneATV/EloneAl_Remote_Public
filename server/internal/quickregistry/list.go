package quickregistry

import (
	"context"
	"errors"
)

const PageSize = 100

type Device struct {
	ID     string
	Status string
}

// List returns at most PageSize+1 rows; the extra row indicates another page.
func (s *Store) List(ctx context.Context, after string) ([]Device, error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("database unavailable")
	}
	rows, err := s.DB.QueryContext(ctx,
		"SELECT public_device_id, status FROM quick_devices WHERE public_device_id > ? ORDER BY public_device_id LIMIT 101", after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	devices := make([]Device, 0, PageSize+1)
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Status); err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, rows.Err()
}
