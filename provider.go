// Package dreamhost implements a DNS record management client compatible
// with the libdns interfaces for DreamHost, and the Caddy DNS provider
// module that wraps it.
//
// It uses the DreamHost API v1 (https://developers.dreamhost.com/). Notes
// that shape this implementation:
//   - Writes are asynchronous: each create, update, or delete returns a
//     task, and DreamHost applies changes in batches that can take several
//     minutes. Each method submits all of its changes first, then polls
//     all their tasks until they finish before returning.
//   - Existing records are identified for update and delete by the exact
//     canonical value the API returns when listing, never a reconstructed
//     one, so every write is preceded by a listing.
//   - TTLs are not configurable. TTL values on input records are ignored,
//     and records read back report a TTL of 0 (meaning "unknown" in libdns).
//   - MX records can be read but not yet written through the API.
//   - Records managed by DreamHost (isProtected) cannot be changed.
package dreamhost

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

// Provider implements the libdns interfaces for DreamHost,
// and is also the Caddy module (see caddy.go).
type Provider struct {
	// APIKey is a DreamHost API key with the dns:read and dns:write
	// permissions. Create one at https://panel.dreamhost.com/?tree=api.dashboard
	// (keys for the legacy DreamHost API do not work).
	APIKey string `json:"api_key,omitempty"`

	// APIURL optionally overrides the DreamHost API base URL
	// (default https://api.dreamhost.com). Mainly useful for testing.
	APIURL string `json:"api_url,omitempty"`

	// pollInterval is the initial delay between task status checks.
	pollInterval time.Duration

	// Every write lists the zone first to find canonical record values,
	// so writes are serialized to keep that listing current.
	mu sync.Mutex
}

// apiZone converts a libdns zone (with a trailing dot) to the API's form.
func apiZone(zone string) string {
	return strings.TrimSuffix(zone, ".")
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	existing, err := p.listRecords(ctx, apiZone(zone))
	if err != nil {
		return nil, err
	}
	records := make([]libdns.Record, 0, len(existing))
	for _, rec := range existing {
		records = append(records, toLibdns(rec))
	}
	return records, nil
}

// AppendRecords adds records to the zone. Records that already exist are
// left as they are and are included in the returned records.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	existing, err := p.listRecords(ctx, apiZone(zone))
	if err != nil {
		return nil, err
	}
	present := make(map[recordKey]bool, len(existing))
	for _, rec := range existing {
		present[keyOf(toLibdns(rec), zone)] = true
	}

	var writes []writeRecord
	for _, rec := range records {
		k := keyOf(rec, zone)
		if present[k] {
			continue
		}
		w, err := toWrite(rec, zone)
		if err != nil {
			return nil, err
		}
		writes = append(writes, w)
		present[k] = true
	}

	if len(writes) > 0 {
		tasks, err := p.createRecords(ctx, apiZone(zone), writes)
		if err != nil {
			return nil, err
		}
		if err := p.waitTasks(ctx, tasks); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// SetRecords makes the given records the only records of their (name, type)
// pairs in the zone. Records of other names and types are untouched.
// Existing records are changed in place where possible, so a replaced
// value is never briefly absent.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	existing, err := p.listRecords(ctx, apiZone(zone))
	if err != nil {
		return nil, err
	}

	type nameType struct{ name, typ string }
	type group struct {
		desired  []libdns.Record
		wantKeys map[recordKey]bool
		current  []apiRecord
	}
	groups := make(map[nameType]*group)
	var order []nameType
	for _, rec := range records {
		k := keyOf(rec, zone)
		nt := nameType{k.name, k.typ}
		g, ok := groups[nt]
		if !ok {
			g = &group{wantKeys: make(map[recordKey]bool)}
			groups[nt] = g
			order = append(order, nt)
		}
		if !g.wantKeys[k] {
			g.desired = append(g.desired, rec)
			g.wantKeys[k] = true
		}
	}
	for _, rec := range existing {
		k := keyOf(toLibdns(rec), zone)
		if g, ok := groups[nameType{k.name, k.typ}]; ok {
			g.current = append(g.current, rec)
		}
	}

	z := apiZone(zone)
	var tasks []task
	for _, nt := range order {
		g := groups[nt]

		have := make(map[recordKey]bool)
		var unwanted []apiRecord
		for _, rec := range g.current {
			k := keyOf(toLibdns(rec), zone)
			if g.wantKeys[k] {
				have[k] = true
				continue
			}
			if rec.IsProtected {
				return nil, fmt.Errorf("%s record %s=%q is managed by DreamHost and cannot be replaced", rec.Type, rec.Name, rec.Value)
			}
			unwanted = append(unwanted, rec)
		}
		var missing []writeRecord
		for _, rec := range g.desired {
			if have[keyOf(rec, zone)] {
				continue
			}
			w, err := toWrite(rec, zone)
			if err != nil {
				return nil, err
			}
			missing = append(missing, w)
		}

		for len(unwanted) > 0 && len(missing) > 0 {
			t, err := p.updateRecord(ctx, z, unwanted[0].ident(), missing[0])
			if err != nil {
				return nil, fmt.Errorf("updating %s %s: %w", nt.typ, nt.name, err)
			}
			tasks = append(tasks, t)
			unwanted, missing = unwanted[1:], missing[1:]
		}
		for _, rec := range unwanted {
			t, err := p.deleteRecord(ctx, z, rec.ident())
			if err != nil {
				if isAPIErrorCode(err, "dns_record_not_found") {
					continue
				}
				return nil, fmt.Errorf("deleting %s %s: %w", nt.typ, nt.name, err)
			}
			tasks = append(tasks, t)
		}
		if len(missing) > 0 {
			ts, err := p.createRecords(ctx, z, missing)
			if err != nil {
				return nil, fmt.Errorf("creating %s %s: %w", nt.typ, nt.name, err)
			}
			tasks = append(tasks, ts...)
		}
	}
	if err := p.waitTasks(ctx, tasks); err != nil {
		return nil, err
	}
	return records, nil
}

// DeleteRecords deletes the records from the zone. An empty type or data
// on an input record matches any type or data. Records that do not exist
// are skipped. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	existing, err := p.listRecords(ctx, apiZone(zone))
	if err != nil {
		return nil, err
	}

	z := apiZone(zone)
	var deleted []libdns.Record
	var tasks []task
	done := make(map[recordIdent]bool)
	for _, rec := range records {
		filter := keyOf(rec, zone)
		wildcard := filter.typ == "" || filter.data == ""

		for _, ex := range existing {
			if done[ex.ident()] {
				continue
			}
			libRec := toLibdns(ex)
			if !matches(keyOf(libRec, zone), filter) {
				continue
			}
			if ex.IsProtected {
				if wildcard {
					continue
				}
				return deleted, fmt.Errorf("%s record %s=%q is managed by DreamHost and cannot be deleted", ex.Type, ex.Name, ex.Value)
			}
			t, err := p.deleteRecord(ctx, z, ex.ident())
			done[ex.ident()] = true
			if err != nil {
				if isAPIErrorCode(err, "dns_record_not_found") {
					continue
				}
				return nil, fmt.Errorf("deleting %s %s: %w", ex.Type, ex.Name, err)
			}
			tasks = append(tasks, t)
			deleted = append(deleted, libRec)
		}
	}
	if err := p.waitTasks(ctx, tasks); err != nil {
		return nil, err
	}
	return deleted, nil
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
