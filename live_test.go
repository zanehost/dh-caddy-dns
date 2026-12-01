package dreamhost

// Live integration test against the real DreamHost API.
//
// It is skipped unless DREAMHOST_API_KEY and DREAMHOST_TEST_ZONE are set.
// The key must have the dns:read and dns:write permissions. It creates one
// TXT record named _libdns-live-test in the zone, verifies it is listed,
// replaces its value with SetRecords, then deletes it.
//
//	DREAMHOST_API_KEY=... DREAMHOST_TEST_ZONE=example.com go test -v -run TestLive

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

const liveTestName = "_libdns-live-test"

func TestLive(t *testing.T) {
	apiKey := os.Getenv("DREAMHOST_API_KEY")
	zone := os.Getenv("DREAMHOST_TEST_ZONE")
	if apiKey == "" || zone == "" {
		t.Skip("DREAMHOST_API_KEY and DREAMHOST_TEST_ZONE not both set; skipping live API test")
	}
	zone = strings.TrimSuffix(zone, ".") + "."

	p := &Provider{APIKey: apiKey}
	// DreamHost applies DNS changes in batches; each step below has been
	// observed to take about three minutes.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	// Best-effort cleanup even if an assertion below fails.
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		p.DeleteRecords(cleanupCtx, zone, []libdns.Record{
			libdns.RR{Name: liveTestName, Type: "TXT"},
		})
	})

	find := func(value string) bool {
		t.Helper()
		records, err := p.GetRecords(ctx, zone)
		if err != nil {
			t.Fatalf("GetRecords: %v", err)
		}
		for _, rec := range records {
			if txt, ok := rec.(libdns.TXT); ok && txt.Name == liveTestName && txt.Text == value {
				return true
			}
		}
		return false
	}

	suffix := fmt.Sprintf("%d-%d", time.Now().Unix(), rand.Intn(1e6))
	first := "libdns-test-" + suffix
	second := "libdns-test-replaced-" + suffix

	start := time.Now()
	if _, err := p.AppendRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: liveTestName, Text: first}}); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	t.Logf("created TXT %s.%s = %q (%v)", liveTestName, zone, first, time.Since(start).Round(time.Millisecond))
	if !find(first) {
		t.Fatal("created record not found via GetRecords")
	}

	start = time.Now()
	if _, err := p.SetRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: liveTestName, Text: second}}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	t.Logf("replaced value via SetRecords (%v)", time.Since(start).Round(time.Millisecond))
	if find(first) || !find(second) {
		t.Fatal("SetRecords did not replace the value")
	}

	start = time.Now()
	deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: liveTestName, Text: second}})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 1 {
		t.Fatalf("DeleteRecords returned %d records, want 1", len(deleted))
	}
	t.Logf("deleted (%v)", time.Since(start).Round(time.Millisecond))
	if find(second) {
		t.Fatal("record still present after DeleteRecords")
	}
}
