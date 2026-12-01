package dreamhost

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/libdns/libdns"
)

// toLibdns converts a record from the API into a libdns record.
func toLibdns(rec apiRecord) libdns.Record {
	f := rec.Fields
	rr := libdns.RR{Name: rec.Name, Type: rec.Type, Data: rec.Value}

	switch rec.Type {
	case "A", "AAAA":
		rr.Data = f.IP
	case "CNAME", "NS", "PTR", "ALIAS", "TXT":
		rr.Data = f.Content
	case "MX":
		rr.Data = fmt.Sprintf("%d %s", f.Priority, f.Content)
	case "SRV":
		rr.Name = srvName(f.SymbolicName, f.Protocol, f.Sub)
		rr.Data = fmt.Sprintf("%d %d %d %s", f.Priority, f.Weight, f.Port, f.Content)
	case "CAA":
		var flag uint8
		json.Unmarshal(f.Flag, &flag)
		return libdns.CAA{Name: rec.Name, Flags: flag, Tag: f.Tag, Value: f.Value}
	}

	if rr.Name == "" {
		rr.Name = "@"
	}
	if parsed, err := rr.Parse(); err == nil {
		return parsed
	}
	return rr
}

func srvName(service, proto, sub string) string {
	name := "_" + service + "._" + proto
	if sub != "" && sub != "@" {
		name += "." + sub
	}
	return name
}

// toWrite converts a libdns record into the API's create/update form.
// zone is in libdns form (with a trailing dot).
func toWrite(rec libdns.Record, zone string) (writeRecord, error) {
	rr := rec.RR()
	parsed, err := rr.Parse()
	if err != nil {
		return writeRecord{}, fmt.Errorf("invalid %s record %q: %w", rr.Type, rr.Name, err)
	}
	name := relName(rr.Name, zone)

	switch r := parsed.(type) {
	case libdns.Address:
		return writeRecord{Name: name, Type: r.RR().Type, Fields: map[string]any{"ip": r.IP.String()}}, nil
	case libdns.CNAME:
		return writeRecord{Name: name, Type: "CNAME", Fields: map[string]any{"content": r.Target}}, nil
	case libdns.NS:
		return writeRecord{Name: name, Type: "NS", Fields: map[string]any{"content": r.Target}}, nil
	case libdns.TXT:
		return writeRecord{Name: name, Type: "TXT", Fields: map[string]any{"content": r.Text}}, nil
	case libdns.CAA:
		return writeRecord{Name: name, Type: "CAA", Fields: map[string]any{
			"flag": r.Flags, "tag": r.Tag, "value": r.Value,
		}}, nil
	case libdns.SRV:
		sub := relName(r.Name, zone)
		return writeRecord{Type: "SRV", Fields: map[string]any{
			"priority":     r.Priority,
			"weight":       r.Weight,
			"port":         r.Port,
			"content":      r.Target,
			"symbolicName": r.Service,
			"protocol":     r.Transport,
			"sub":          sub,
		}}, nil
	case libdns.MX:
		return writeRecord{}, fmt.Errorf("MX records cannot be created or changed through the DreamHost API yet")
	case libdns.RR:
		switch r.Type {
		case "PTR", "ALIAS":
			return writeRecord{Name: name, Type: r.Type, Fields: map[string]any{"content": r.Data}}, nil
		}
	}
	return writeRecord{}, fmt.Errorf("record type %s is not supported by this provider", rr.Type)
}

// relName normalizes a libdns record name to the API's relative form,
// with "@" for the zone apex.
func relName(name, zone string) string {
	if strings.HasSuffix(name, ".") {
		name = libdns.RelativeName(name, zone)
	}
	if name == "" {
		return "@"
	}
	return name
}

// recordKey is a normalized (name, type, data) triple used to decide
// whether two records are the same.
type recordKey struct {
	name, typ, data string
}

func keyOf(rec libdns.Record, zone string) recordKey {
	rr := rec.RR()
	if parsed, err := rr.Parse(); err == nil {
		rr = parsed.RR()
	}
	k := recordKey{
		name: strings.ToLower(relName(rr.Name, zone)),
		typ:  strings.ToUpper(rr.Type),
		data: rr.Data,
	}
	switch k.typ {
	case "CNAME", "NS", "PTR", "ALIAS", "MX", "SRV":
		// Hostname targets compare case-insensitively, with or without
		// the trailing dot.
		k.data = strings.TrimSuffix(strings.ToLower(k.data), ".")
	}
	return k
}

// matches reports whether existing satisfies a (possibly partial) libdns
// record used as a deletion filter: empty type or data act as wildcards.
func matches(existing, filter recordKey) bool {
	return existing.name == filter.name &&
		(filter.typ == "" || existing.typ == filter.typ) &&
		(filter.data == "" || existing.data == filter.data)
}
