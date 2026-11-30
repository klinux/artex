package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Recon sources (D6, migration 0022): passive-recon APIs that task traffic
// may reach through the ARTEX proxies without a per-task approval. Proxy
// only: the firewall feeder never reads this table. The caller (intercept.
// ValidateReconSource) normalises and validates the host and port; the table
// repeats the basic checks.

// ReconSource is one entry of the list.
type ReconSource struct {
	ID      int64     `json:"id"`
	Host    string    `json:"host"`
	Port    int       `json:"port"`
	Note    string    `json:"note"`
	AddedBy string    `json:"added_by"`
	AddedAt time.Time `json:"added_at"`
}

// ReconSourceChange is one row of target_recon_source_log.
type ReconSourceChange struct {
	ID        int64           `json:"id"`
	ChangedAt time.Time       `json:"changed_at"`
	ChangedBy string          `json:"changed_by"`
	Action    string          `json:"action"`
	Host      string          `json:"host"`
	Port      int             `json:"port"`
	Before    json.RawMessage `json:"before"`
	After     json.RawMessage `json:"after"`
}

// ErrReconSourceExists is returned by AddReconSource for a duplicate entry.
var ErrReconSourceExists = errors.New("the recon source already exists")

// ErrReconSourceNotFound is returned by RemoveReconSource for an unknown id.
var ErrReconSourceNotFound = errors.New("no such recon source")

// ListReconSources returns the list ordered by host and port.
func (d *DB) ListReconSources() ([]ReconSource, error) {
	rows, err := d.Query(`SELECT id, host, port, note, added_by, added_at FROM target_recon_sources ORDER BY host, port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReconSource{}
	for rows.Next() {
		var r ReconSource
		if err := rows.Scan(&r.ID, &r.Host, &r.Port, &r.Note, &r.AddedBy, &r.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReconSourceKeys returns the id of each entry by TargetKey(host, port).
func (d *DB) ReconSourceKeys() (map[string]int64, error) {
	list, err := d.ListReconSources()
	if err != nil {
		return nil, err
	}
	keys := make(map[string]int64, len(list))
	for _, r := range list {
		keys[TargetKey(r.Host, r.Port)] = r.ID
	}
	return keys, nil
}

// AddReconSource adds an entry and logs the change with its approver, in one
// transaction.
func (d *DB) AddReconSource(host string, port int, note, approver string) (ReconSource, error) {
	if approver == "" {
		return ReconSource{}, errors.New("a recon source change needs an approver")
	}
	tx, err := d.Begin()
	if err != nil {
		return ReconSource{}, err
	}
	defer tx.Rollback()
	r := ReconSource{Host: host, Port: port, Note: note, AddedBy: approver}
	err = tx.QueryRow(`INSERT INTO target_recon_sources(host, port, note, added_by) VALUES ($1, $2, $3, $4)
ON CONFLICT (host, port) DO NOTHING RETURNING id, added_at`, host, port, note, approver).Scan(&r.ID, &r.AddedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ReconSource{}, fmt.Errorf("%w: %s", ErrReconSourceExists, TargetKey(host, port))
	}
	if err != nil {
		return ReconSource{}, err
	}
	after, _ := json.Marshal(r)
	if _, err := tx.Exec(`INSERT INTO target_recon_source_log(changed_by, action, host, port, before, after)
VALUES ($1, 'add', $2, $3, NULL, $4::jsonb)`, approver, host, port, string(after)); err != nil {
		return ReconSource{}, err
	}
	return r, tx.Commit()
}

// RemoveReconSource deletes an entry and logs the change, in one transaction.
func (d *DB) RemoveReconSource(id int64, approver string) (ReconSource, error) {
	if approver == "" {
		return ReconSource{}, errors.New("a recon source change needs an approver")
	}
	tx, err := d.Begin()
	if err != nil {
		return ReconSource{}, err
	}
	defer tx.Rollback()
	var r ReconSource
	err = tx.QueryRow(`DELETE FROM target_recon_sources WHERE id = $1 RETURNING id, host, port, note, added_by, added_at`, id).
		Scan(&r.ID, &r.Host, &r.Port, &r.Note, &r.AddedBy, &r.AddedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ReconSource{}, ErrReconSourceNotFound
	}
	if err != nil {
		return ReconSource{}, err
	}
	before, _ := json.Marshal(r)
	if _, err := tx.Exec(`INSERT INTO target_recon_source_log(changed_by, action, host, port, before, after)
VALUES ($1, 'remove', $2, $3, $4::jsonb, NULL)`, approver, r.Host, r.Port, string(before)); err != nil {
		return ReconSource{}, err
	}
	return r, tx.Commit()
}

// ListReconSourceLog returns the most recent changes, newest first.
func (d *DB) ListReconSourceLog(limit int) ([]ReconSourceChange, error) {
	rows, err := d.Query(`SELECT id, changed_at, changed_by, action, host, port, before, after
FROM target_recon_source_log ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReconSourceChange{}
	for rows.Next() {
		var c ReconSourceChange
		var before, after []byte
		if err := rows.Scan(&c.ID, &c.ChangedAt, &c.ChangedBy, &c.Action, &c.Host, &c.Port, &before, &after); err != nil {
			return nil, err
		}
		c.Before, c.After = before, after
		out = append(out, c)
	}
	return out, rows.Err()
}
