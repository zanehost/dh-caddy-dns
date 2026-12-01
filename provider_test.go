package dreamhost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/libdns"
)

// fakeDreamHost is an in-memory implementation of the DreamHost API v1
// DNS and task endpoints for a single zone.
type fakeDreamHost struct {
	t    *testing.T
	zone string

	mu       sync.Mutex
	records  []apiRecord
	tasks    map[string]int // task ID -> remaining "scheduled" polls
	nextTask int

	// throttleNext makes the next write respond 429 once.
	throttleNext bool
	// seenIdempotencyKeys counts requests per Idempotency-Key.
	seenIdempotencyKeys map[string]int
	writes              int
	// events records the order of write submissions ("write") and
	// task status checks ("poll").
	events []string
}

func newFake(t *testing.T, records ...apiRecord) *fakeDreamHost {
	f := &fakeDreamHost{
		t:                   t,
		zone:                "example.com",
		tasks:               map[string]int{},
		seenIdempotencyKeys: map[string]int{},
	}
	for _, r := range records {
		f.records = append(f.records, f.canonicalize(r))
	}
	return f
}

// canonicalize fills in the derived fields the real API returns. TXT
// values are deliberately given a canonical form (quoted) that differs
// from the raw content, to check the client never reconstructs them.
func (f *fakeDreamHost) canonicalize(r apiRecord) apiRecord {
	if r.Name == "" {
		r.Name = "@"
	}
	r.Domain = f.zone
	if r.Name != "@" {
		r.Domain = r.Name + "." + f.zone
	}
	switch r.Type {
	case "A", "AAAA":
		r.Value = r.Fields.IP
	case "TXT":
		r.Value = strconv.Quote(r.Fields.Content)
	case "SRV":
		r.Name = srvName(r.Fields.SymbolicName, r.Fields.Protocol, r.Fields.Sub)
		r.Value = fmt.Sprintf("%d %d %d %s", r.Fields.Priority, r.Fields.Weight, r.Fields.Port, r.Fields.Content)
	case "CAA":
		r.Value = fmt.Sprintf("%s %s %q", r.Fields.Flag, r.Fields.Tag, r.Fields.Value)
	default:
		r.Value = r.Fields.Content
	}
	return r
}

func (f *fakeDreamHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer testkey" {
		writeJSON(w, 401, map[string]any{"code": "unauthorized", "message": "Authentication is required."})
		return
	}

	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/tasks/"); ok {
		f.events = append(f.events, "poll")
		left, exists := f.tasks[id]
		if !exists {
			writeJSON(w, 404, map[string]any{"code": "task_not_found"})
			return
		}
		status := "success"
		if left > 0 {
			status = "scheduled"
			f.tasks[id] = left - 1
		}
		writeJSON(w, 200, map[string]any{"taskId": id, "status": status, "createdAt": time.Now()})
		return
	}

	if r.URL.Path != "/v1/dns/"+f.zone {
		writeJSON(w, 404, map[string]any{"code": "domain_not_found", "message": "The domain was not found."})
		return
	}

	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"data": f.records})
		return
	}

	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		f.t.Errorf("%s request without Idempotency-Key", r.Method)
	}
	f.seenIdempotencyKeys[key]++
	if f.throttleNext {
		f.throttleNext = false
		w.Header().Set("Retry-After", "0")
		writeJSON(w, 429, map[string]any{"code": "rate_limit_exceeded"})
		return
	}
	f.writes++
	f.events = append(f.events, "write")

	switch r.Method {
	case http.MethodPost:
		var body struct {
			Records []apiRecord `json:"records"`
		}
		if !f.decodeStrict(w, r, &body, []string{"records"}) {
			return
		}
		for _, rec := range body.Records {
			f.records = append(f.records, f.canonicalize(rec))
		}
	case http.MethodPut:
		var body struct {
			CurrentRecord recordIdent `json:"currentRecord"`
			NewRecord     apiRecord   `json:"newRecord"`
		}
		if !f.decodeStrict(w, r, &body, []string{"currentRecord", "newRecord"}) {
			return
		}
		i := f.find(body.CurrentRecord)
		if i < 0 {
			writeJSON(w, 404, map[string]any{"code": "dns_record_not_found"})
			return
		}
		if f.records[i].IsProtected {
			writeJSON(w, 403, map[string]any{"code": "dns_record_protected"})
			return
		}
		f.records[i] = f.canonicalize(body.NewRecord)
	case http.MethodDelete:
		var body struct {
			Record recordIdent `json:"record"`
		}
		if !f.decodeStrict(w, r, &body, []string{"record"}) {
			return
		}
		i := f.find(body.Record)
		if i < 0 {
			writeJSON(w, 404, map[string]any{"code": "dns_record_not_found"})
			return
		}
		if f.records[i].IsProtected {
			writeJSON(w, 403, map[string]any{"code": "dns_record_protected"})
			return
		}
		f.records = append(f.records[:i], f.records[i+1:]...)
	default:
		writeJSON(w, 405, map[string]any{"code": "method_not_allowed"})
		return
	}

	f.nextTask++
	id := strconv.Itoa(f.nextTask)
	f.tasks[id] = 1 // one "scheduled" poll before success
	writeJSON(w, 202, map[string]any{"taskId": id, "status": "scheduled", "createdAt": time.Now(), "completedAt": nil})
}

// decodeStrict decodes a request body, rejecting unknown top-level
// properties and unknown properties inside record objects, as the real
// API does.
func (f *fakeDreamHost) decodeStrict(w http.ResponseWriter, r *http.Request, v any, allowed []string) bool {
	var raw map[string]json.RawMessage
	buf := new(bytes.Buffer)
	buf.ReadFrom(r.Body)
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		writeJSON(w, 400, map[string]any{"code": "invalid_parameter", "message": err.Error()})
		return false
	}
	for k := range raw {
		if !contains(allowed, k) {
			f.t.Errorf("unexpected request property %q", k)
		}
	}
	checkRecord := func(m json.RawMessage) {
		var rec map[string]json.RawMessage
		json.Unmarshal(m, &rec)
		for k := range rec {
			if !contains([]string{"name", "type", "fields", "value"}, k) {
				f.t.Errorf("unexpected record property %q", k)
			}
		}
		var typ string
		json.Unmarshal(rec["type"], &typ)
		if _, hasName := rec["name"]; typ == "SRV" && hasName && rec["fields"] != nil {
			f.t.Errorf("SRV record must not include name")
		}
	}
	if recs, ok := raw["records"]; ok {
		var list []json.RawMessage
		json.Unmarshal(recs, &list)
		for _, m := range list {
			checkRecord(m)
		}
	}
	for _, k := range []string{"newRecord", "currentRecord", "record"} {
		if m, ok := raw[k]; ok {
			checkRecord(m)
		}
	}
	if err := json.Unmarshal(buf.Bytes(), v); err != nil {
		writeJSON(w, 400, map[string]any{"code": "invalid_parameter", "message": err.Error()})
		return false
	}
	return true
}

func (f *fakeDreamHost) find(id recordIdent) int {
	for i, rec := range f.records {
		if rec.Name == id.Name && rec.Type == id.Type && rec.Value == id.Value {
			return i
		}
	}
	return -1
}

func (f *fakeDreamHost) values(name, typ string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, rec := range f.records {
		if rec.Name == name && rec.Type == typ {
			out = append(out, rec.Value)
		}
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func newTestProvider(t *testing.T, fake *fakeDreamHost) *Provider {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	return &Provider{APIKey: "testkey", APIURL: server.URL, pollInterval: time.Millisecond}
}

const testZone = "example.com."

func txt(name, content string) apiRecord {
	return apiRecord{Name: name, Type: "TXT", Fields: apiFields{Content: content}}
}

func a(name, ip string) apiRecord {
	return apiRecord{Name: name, Type: "A", Fields: apiFields{IP: ip}}
}

func TestGetRecords(t *testing.T) {
	fake := newFake(t,
		a("@", "203.0.113.1"),
		apiRecord{Name: "www", Type: "CNAME", Fields: apiFields{Content: "example.com."}},
		txt("_dmarc", "v=DMARC1; p=none"),
		apiRecord{Type: "SRV", Fields: apiFields{Priority: 10, Weight: 5, Port: 5060, Content: "sip.example.com.", SymbolicName: "sip", Protocol: "tcp", Sub: "@"}},
		apiRecord{Name: "@", Type: "CAA", Fields: apiFields{Flag: json.RawMessage("0"), Tag: "issue", Value: "letsencrypt.org"}},
	)
	p := newTestProvider(t, fake)

	got, err := p.GetRecords(context.Background(), testZone)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d records, want 5", len(got))
	}
	if r, ok := got[0].(libdns.Address); !ok || r.Name != "@" || r.IP != netip.MustParseAddr("203.0.113.1") {
		t.Errorf("A record = %#v", got[0])
	}
	if r, ok := got[1].(libdns.CNAME); !ok || r.Name != "www" || r.Target != "example.com." {
		t.Errorf("CNAME record = %#v", got[1])
	}
	if r, ok := got[2].(libdns.TXT); !ok || r.Name != "_dmarc" || r.Text != "v=DMARC1; p=none" {
		t.Errorf("TXT record = %#v (must use fields.content, not the quoted canonical value)", got[2])
	}
	if r, ok := got[3].(libdns.SRV); !ok || r.Service != "sip" || r.Transport != "tcp" || r.Name != "@" || r.Port != 5060 {
		t.Errorf("SRV record = %#v", got[3])
	}
	if r, ok := got[4].(libdns.CAA); !ok || r.Tag != "issue" || r.Value != "letsencrypt.org" {
		t.Errorf("CAA record = %#v", got[4])
	}
}

func TestAppendRecords(t *testing.T) {
	fake := newFake(t)
	p := newTestProvider(t, fake)
	rec := libdns.TXT{Name: "_acme-challenge", Text: "token123"}

	added, err := p.AppendRecords(context.Background(), testZone, []libdns.Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 {
		t.Fatalf("got %d added, want 1", len(added))
	}
	if got := fake.values("_acme-challenge", "TXT"); len(got) != 1 || got[0] != `"token123"` {
		t.Fatalf("stored TXT values = %v", got)
	}

	// Appending again is idempotent, and still returns the record
	// (certmagic requires exactly one record back).
	writes := fake.writes
	added, err = p.AppendRecords(context.Background(), testZone, []libdns.Record{rec})
	if err != nil {
		t.Fatalf("re-append: %v", err)
	}
	if len(added) != 1 {
		t.Fatalf("re-append returned %d records, want 1", len(added))
	}
	if fake.writes != writes {
		t.Errorf("re-append made %d write requests, want 0", fake.writes-writes)
	}
}

func TestAppendRecordsRetriesWithSameIdempotencyKey(t *testing.T) {
	fake := newFake(t)
	fake.throttleNext = true
	p := newTestProvider(t, fake)

	_, err := p.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.seenIdempotencyKeys) != 1 {
		t.Fatalf("saw %d idempotency keys, want 1 reused across the retry", len(fake.seenIdempotencyKeys))
	}
	for _, n := range fake.seenIdempotencyKeys {
		if n != 2 {
			t.Errorf("key used %d times, want 2 (throttled + retried)", n)
		}
	}
}

func TestAppendSRVOmitsName(t *testing.T) {
	fake := newFake(t)
	p := newTestProvider(t, fake)
	_, err := p.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.SRV{Service: "xmpp", Transport: "tcp", Name: "chat", Priority: 1, Weight: 2, Port: 5222, Target: "xmpp.example.com."},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := fake.values("_xmpp._tcp.chat", "SRV"); len(got) != 1 {
		t.Errorf("stored SRV records = %v", got)
	}
}

func TestAppendMXUnsupported(t *testing.T) {
	p := newTestProvider(t, newFake(t))
	_, err := p.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.MX{Name: "@", Preference: 10, Target: "mail.example.com."},
	})
	if err == nil || !strings.Contains(err.Error(), "MX") {
		t.Fatalf("err = %v, want MX unsupported error", err)
	}
}

func TestSetRecords(t *testing.T) {
	fake := newFake(t,
		a("home", "203.0.113.1"),
		a("home", "203.0.113.2"),
		a("home", "203.0.113.9"),
		txt("keep", "untouched"),
	)
	p := newTestProvider(t, fake)

	_, err := p.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.Address{Name: "home", IP: netip.MustParseAddr("203.0.113.2")},
		libdns.Address{Name: "home", IP: netip.MustParseAddr("203.0.113.3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.2", "203.0.113.3"}
	if got := fake.values("home", "A"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("home A records = %v, want %v", got, want)
	}
	if got := fake.values("keep", "TXT"); len(got) != 1 {
		t.Errorf("unrelated TXT record was touched: %v", got)
	}
}

func TestSetRecordsRefusesProtected(t *testing.T) {
	protected := a("@", "203.0.113.1")
	protected.IsProtected = true
	fake := newFake(t, protected)
	p := newTestProvider(t, fake)

	_, err := p.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.Address{Name: "@", IP: netip.MustParseAddr("198.51.100.1")},
	})
	if err == nil || !strings.Contains(err.Error(), "managed by DreamHost") {
		t.Fatalf("err = %v, want protected-record error", err)
	}
	if fake.writes != 0 {
		t.Errorf("made %d writes, want 0", fake.writes)
	}
}

func TestDeleteRecords(t *testing.T) {
	protected := txt("_acme-challenge", "system")
	protected.IsProtected = true
	fake := newFake(t,
		txt("_acme-challenge", "token1"),
		txt("_acme-challenge", "token2"),
		protected,
		a("@", "203.0.113.1"),
	)
	p := newTestProvider(t, fake)

	// Exact delete, identified by the canonical value from the listing.
	deleted, err := p.DeleteRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 {
		t.Fatalf("exact delete removed %d records, want 1", len(deleted))
	}

	// Wildcard delete skips the protected record.
	deleted, err = p.DeleteRecords(context.Background(), testZone, []libdns.Record{
		libdns.RR{Name: "_acme-challenge", Type: "TXT"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 {
		t.Fatalf("wildcard delete removed %d records, want 1", len(deleted))
	}
	if got := fake.values("_acme-challenge", "TXT"); len(got) != 1 || got[0] != `"system"` {
		t.Errorf("remaining TXT = %v, want only the protected one", got)
	}

	// Deleting something absent is not an error.
	deleted, err = p.DeleteRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "nope", Text: "nothing"},
	})
	if err != nil || len(deleted) != 0 {
		t.Errorf("absent delete: deleted=%v err=%v", deleted, err)
	}
}

func TestAPIErrors(t *testing.T) {
	fake := newFake(t)
	p := newTestProvider(t, fake)

	p.APIKey = "wrong"
	_, err := p.GetRecords(context.Background(), testZone)
	if !isAPIErrorCode(err, "unauthorized") {
		t.Errorf("bad key: err = %v", err)
	}

	p.APIKey = "testkey"
	_, err = p.GetRecords(context.Background(), "other.org.")
	if !isAPIErrorCode(err, "domain_not_found") {
		t.Errorf("unknown zone: err = %v", err)
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		wantKey string
		wantErr bool
	}{
		{"inline", `dreamhost mykey`, "mykey", false},
		{"block", "dreamhost {\n\tapi_key mykey\n}", "mykey", false},
		{"both", "dreamhost mykey {\n\tapi_key other\n}", "", true},
		{"missing", `dreamhost`, "", true},
		{"unknown directive", "dreamhost {\n\tbogus x\n}", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := new(Provider)
			err := p.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.APIKey != tc.wantKey {
				t.Errorf("APIKey = %q, want %q", p.APIKey, tc.wantKey)
			}
		})
	}
}

func TestDeleteRecordsSubmitsAllBeforeWaiting(t *testing.T) {
	fake := newFake(t,
		txt("_acme-challenge", "a"),
		txt("_acme-challenge", "b"),
		txt("_acme-challenge", "c"),
	)
	p := newTestProvider(t, fake)

	deleted, err := p.DeleteRecords(context.Background(), testZone, []libdns.Record{
		libdns.RR{Name: "_acme-challenge", Type: "TXT"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 3 {
		t.Fatalf("deleted %d records, want 3", len(deleted))
	}
	// DreamHost tasks take minutes, so all three deletions must be
	// submitted before any task is waited on.
	want := "write write write poll"
	if got := strings.Join(fake.events, " "); !strings.HasPrefix(got, want) {
		t.Errorf("request order = %q, want it to start with %q", got, want)
	}
}
