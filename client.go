package dreamhost

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// defaultAPIURL is the DreamHost API base URL. See
// https://developers.dreamhost.com/
const defaultAPIURL = "https://api.dreamhost.com"

const (
	// maxAttempts bounds retries of requests that fail with 429 or a
	// transient server/network error.
	maxAttempts = 5

	// maxRecordsPerCreate keeps each create request within the API's limits
	// of 38 records per request and 30 records of the same type.
	maxRecordsPerCreate = 30

	defaultPollInterval    = time.Second
	defaultMaxPollInterval = 5 * time.Second
)

// apiRecord is a DNS record as returned by GET /v1/dns/{domain}.
type apiRecord struct {
	Name        string    `json:"name"`
	Domain      string    `json:"domain"`
	Type        string    `json:"type"`
	Value       string    `json:"value"`
	Fields      apiFields `json:"fields"`
	IsProtected bool      `json:"isProtected"`
	ManagedBy   *string   `json:"managedBy"`
}

// apiFields is the union of the type-specific "fields" objects the API
// returns. Only the members relevant to the record's type are populated.
type apiFields struct {
	IP           string          `json:"ip"`
	Content      string          `json:"content"`
	Priority     int             `json:"priority"`
	Weight       int             `json:"weight"`
	Port         int             `json:"port"`
	SymbolicName string          `json:"symbolicName"`
	Protocol     string          `json:"protocol"`
	Sub          string          `json:"sub"`
	Tag          string          `json:"tag"`
	Value        string          `json:"value"`
	Flag         json.RawMessage `json:"flag"` // integer for CAA, string for NAPTR
}

// recordIdent identifies an existing record for update and delete. Value
// must be the canonical value exactly as returned by the list endpoint.
type recordIdent struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (r apiRecord) ident() recordIdent {
	return recordIdent{Name: r.Name, Type: r.Type, Value: r.Value}
}

// writeRecord is a record in a create or update request. The API rejects
// unknown properties, so Fields must hold exactly the type's fields, and
// Name must be omitted for SRV records.
type writeRecord struct {
	Name   string         `json:"name,omitempty"`
	Type   string         `json:"type"`
	Fields map[string]any `json:"fields"`
}

// task is the asynchronous operation handle returned by write endpoints.
type task struct {
	TaskID string `json:"taskId"`
	Status string `json:"status"`
}

// APIError is an error response from the DreamHost API.
type APIError struct {
	StatusCode          int      `json:"-"`
	Code                string   `json:"code"`
	Message             string   `json:"message"`
	CorrelationID       string   `json:"correlationId"`
	RequiredPermissions []string `json:"requiredPermissions"`
	Details             []struct {
		Field   string `json:"field"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"details"`
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "dreamhost: HTTP %d", e.StatusCode)
	if e.Code != "" {
		fmt.Fprintf(&b, " %s", e.Code)
	}
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	for _, d := range e.Details {
		fmt.Fprintf(&b, "; %s: %s", d.Field, d.Message)
	}
	if len(e.RequiredPermissions) > 0 {
		fmt.Fprintf(&b, " (API key needs permission: %s)", strings.Join(e.RequiredPermissions, ", "))
	}
	if e.CorrelationID != "" {
		fmt.Fprintf(&b, " [correlation ID %s]", e.CorrelationID)
	}
	return b.String()
}

func isAPIErrorCode(err error, code string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == code
}

// request sends one API request and decodes a successful JSON response
// into out (if non-nil). Requests are retried on 429, 5xx, and network
// errors. Writes carry an Idempotency-Key, reused across retries, so a
// retried write is never applied twice.
func (p *Provider) request(ctx context.Context, method, path string, query url.Values, body, out any) error {
	if p.APIKey == "" {
		return fmt.Errorf("dreamhost: missing API key")
	}

	base := strings.TrimSuffix(p.APIURL, "/")
	if base == "" {
		base = defaultAPIURL
	}
	endpoint := base + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}

	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}

	var idempotencyKey string
	if method != http.MethodGet {
		idempotencyKey = newUUID()
	}

	for attempt := 1; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "dh-caddy-dns")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idempotencyKey != "" {
			req.Header.Set("Idempotency-Key", idempotencyKey)
		}

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			if ctx.Err() != nil || attempt >= maxAttempts {
				return err
			}
			if err := sleep(ctx, backoff(attempt)); err != nil {
				return err
			}
			continue
		}
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		resp.Body.Close()
		if err != nil {
			return err
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out == nil || len(respBody) == 0 {
				return nil
			}
			if err := json.Unmarshal(respBody, out); err != nil {
				return fmt.Errorf("dreamhost: decoding %s %s response: %w", method, path, err)
			}
			return nil
		}

		apiErr := &APIError{StatusCode: resp.StatusCode}
		if json.Unmarshal(respBody, apiErr) != nil || apiErr.Code == "" {
			apiErr.Message = strings.TrimSpace(string(respBody))
		}

		retryable := resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode >= 500 ||
			apiErr.Code == "idempotency_key_in_progress"
		if !retryable || attempt >= maxAttempts {
			return apiErr
		}

		delay := backoff(attempt)
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 {
			delay = time.Duration(s) * time.Second
		}
		if err := sleep(ctx, delay); err != nil {
			return fmt.Errorf("%w (gave up waiting to retry: %v)", apiErr, err)
		}
	}
}

func backoff(attempt int) time.Duration {
	return time.Duration(math.Pow(2, float64(attempt-1))) * time.Second
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// newUUID returns a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func dnsPath(zone string) string {
	return "/v1/dns/" + url.PathEscape(zone)
}

// listRecords returns all records in zone (DreamHost form, no trailing dot).
func (p *Provider) listRecords(ctx context.Context, zone string) ([]apiRecord, error) {
	var resp struct {
		Data []apiRecord `json:"data"`
	}
	if err := p.request(ctx, http.MethodGet, dnsPath(zone), nil, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// The write methods below submit a change and return its task without
// waiting for it: DreamHost applies DNS changes in batches that can take
// minutes, so callers submit all their changes first and then wait for
// all the tasks together with waitTasks.

// createRecords submits records for creation.
func (p *Provider) createRecords(ctx context.Context, zone string, records []writeRecord) ([]task, error) {
	var tasks []task
	for start := 0; start < len(records); start += maxRecordsPerCreate {
		end := min(start+maxRecordsPerCreate, len(records))
		var t task
		body := map[string]any{"records": records[start:end]}
		if err := p.request(ctx, http.MethodPost, dnsPath(zone), nil, body, &t); err != nil {
			return tasks, err
		}
		tasks = append(tasks, t)
	}
	return tasks, nil
}

// updateRecord submits a replacement of an existing record.
func (p *Provider) updateRecord(ctx context.Context, zone string, current recordIdent, newRecord writeRecord) (task, error) {
	var t task
	body := map[string]any{"currentRecord": current, "newRecord": newRecord}
	err := p.request(ctx, http.MethodPut, dnsPath(zone), nil, body, &t)
	return t, err
}

// deleteRecord submits the deletion of an existing record.
func (p *Provider) deleteRecord(ctx context.Context, zone string, record recordIdent) (task, error) {
	var t task
	body := map[string]any{"record": record}
	err := p.request(ctx, http.MethodDelete, dnsPath(zone), nil, body, &t)
	return t, err
}

// waitTasks polls tasks until all have finished. It returns an error if
// any task did not succeed.
func (p *Provider) waitTasks(ctx context.Context, tasks []task) error {
	interval := p.pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	pending := tasks
	for {
		var still []task
		for _, t := range pending {
			switch t.Status {
			case "success":
			case "scheduled", "":
				if t.TaskID == "" {
					return fmt.Errorf("dreamhost: write response did not include a task ID")
				}
				still = append(still, t)
			default:
				return fmt.Errorf("dreamhost: DNS change task %s finished with status %q", t.TaskID, t.Status)
			}
		}
		if len(still) == 0 {
			return nil
		}

		if err := sleep(ctx, interval); err != nil {
			return fmt.Errorf("dreamhost: waiting for %d DNS change task(s) (DreamHost can take several minutes): %w", len(still), err)
		}
		interval = min(interval*3/2, defaultMaxPollInterval)

		for i, t := range still {
			id := t.TaskID
			if err := p.request(ctx, http.MethodGet, "/v1/tasks/"+url.PathEscape(id), nil, nil, &still[i]); err != nil {
				return err
			}
			if still[i].TaskID == "" {
				still[i].TaskID = id
			}
		}
		pending = still
	}
}
