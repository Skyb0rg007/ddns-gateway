package porkbun

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// fakeAPI is an in-memory stand-in for the Porkbun HTTP API. It serves the
// subset of endpoints the client uses and records mutations for assertions.
type fakeAPI struct {
	t       *testing.T
	mu      sync.Mutex
	records []recordJSON    // current store (Name is fully qualified, as Porkbun returns)
	deleted []string        // IDs passed to /dns/delete
	creates []createRequest // bodies passed to /dns/create
	keys    []string        // idempotency keys on writes
}

func (f *fakeAPI) server() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(f.serve))
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// All paths start with "dns".
	if len(parts) < 2 || parts[0] != "dns" {
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusBadRequest)
		return
	}

	switch {
	case parts[1] == "retrieve" && r.Method == http.MethodGet:
		f.requireGetAuth(r)
		f.writeJSON(w, retrieveResponse{Status: "SUCCESS", Records: f.records})

	case parts[1] == "create" && r.Method == http.MethodPost:
		var body createRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.creates = append(f.creates, body)
		f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
		f.writeJSON(w, map[string]string{"status": "SUCCESS", "id": "new-id"})

	case parts[1] == "delete" && r.Method == http.MethodPost:
		id := parts[3]
		f.deleted = append(f.deleted, id)
		f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
		kept := f.records[:0:0]
		for _, rec := range f.records {
			if rec.ID != id {
				kept = append(kept, rec)
			}
		}
		f.records = kept
		f.writeJSON(w, struct {
			Status string `json:"status"`
		}{Status: "SUCCESS"})

	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
	}
}

func (f *fakeAPI) requireGetAuth(r *http.Request) {
	if got := r.Header.Get("X-API-Key"); got != "ak" {
		f.t.Errorf("X-API-Key = %q, want %q", got, "ak")
	}
	if got := r.Header.Get("X-Secret-API-Key"); got != "sk" {
		f.t.Errorf("X-Secret-API-Key = %q, want %q", got, "sk")
	}
}

func (f *fakeAPI) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		f.t.Errorf("encode response: %v", err)
	}
}

func newTestClient(t *testing.T, ts *httptest.Server) *Client {
	t.Helper()
	c := New("ak", "sk")
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.baseURL = u
	return c
}

func TestApplyPreflightsTypedContentAndSuppressesDuplicates(t *testing.T) {
	f := &fakeAPI{t: t, records: []recordJSON{
		{ID: "1", Name: "host.example.com", Type: "A", Content: "192.0.2.1", TTL: "600"},
	}}
	ts := f.server()
	defer ts.Close()
	ops := []update.Op{
		{Kind: update.OpAdd, RR: mustRR(t, "host.example.com. 300 IN A 192.0.2.1")},
		{Kind: update.OpAdd, RR: mustRR(t, `txt.example.com. 300 IN TXT "hello world"`)},
		{Kind: update.OpAdd, RR: mustRR(t, `caa.example.com. 300 IN CAA 0 issue "letsencrypt.org"`)},
		{Kind: update.OpAdd, RR: mustRR(t, "sip.example.com. 300 IN SRV 10 20 5060 target.example.com.")},
	}
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{Zone: "example.com.", Ops: ops})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(f.creates) != 3 {
		t.Fatalf("creates = %d, want 3 (duplicate A suppressed)", len(f.creates))
	}
	byType := make(map[string]createRequest)
	for _, create := range f.creates {
		byType[create.Type] = create
	}
	if got := byType["TXT"]; got.Content != `"hello world"` || got.Prio != 0 {
		t.Errorf("TXT create = %+v", got)
	}
	if got := byType["CAA"]; got.Content != `0 issue "letsencrypt.org"` || got.Prio != 0 {
		t.Errorf("CAA create = %+v", got)
	}
	if got := byType["SRV"]; got.Content != "20 5060 target.example.com." || got.Prio != 10 {
		t.Errorf("SRV create = %+v", got)
	}
	for i, key := range f.keys {
		if key == "" {
			t.Errorf("write %d has no idempotency key", i)
		}
	}
}

func TestApplyCancelsAddThenDelete(t *testing.T) {
	f := &fakeAPI{t: t}
	ts := f.server()
	defer ts.Close()
	add := mustRR(t, "host.example.com. 300 IN A 192.0.2.1")
	del := mustRR(t, "host.example.com. 0 IN A 192.0.2.1")
	del.Header().Class = dns.ClassNONE
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops: []update.Op{
			{Kind: update.OpAdd, RR: add},
			{Kind: update.OpDeleteRecord, RR: del},
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(f.creates) != 0 || len(f.deleted) != 0 {
		t.Errorf("creates=%d deletes=%d, want no mutations", len(f.creates), len(f.deleted))
	}
}

func TestApplyPlansEveryDeleteForm(t *testing.T) {
	f := &fakeAPI{t: t, records: []recordJSON{
		{ID: "1", Name: "host.example.com", Type: "A", Content: "192.0.2.1"},
		{ID: "2", Name: "host.example.com", Type: "A", Content: "192.0.2.2"},
		{ID: "3", Name: "host.example.com", Type: "AAAA", Content: "2001:db8::1"},
		{ID: "4", Name: "other.example.com", Type: "A", Content: "192.0.2.4"},
	}}
	ts := f.server()
	defer ts.Close()

	specific := mustRR(t, "host.example.com. 0 IN A 192.0.2.1")
	specific.Header().Class = dns.ClassNONE
	set := mustRR(t, "host.example.com. 0 IN A 192.0.2.2")
	set.Header().Class = dns.ClassANY
	name := mustRR(t, "host.example.com. 0 IN ANY")
	name.Header().Class = dns.ClassANY
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops: []update.Op{
			{Kind: update.OpDeleteRecord, RR: specific},
			{Kind: update.OpDeleteRRSet, RR: set},
			{Kind: update.OpDeleteName, RR: name},
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := strings.Join(f.deleted, ","); got != "1,2,3" {
		t.Errorf("deleted IDs = %s, want 1,2,3", got)
	}
}

func TestApplyRejectsUnsupportedTypeBeforeMutation(t *testing.T) {
	f := &fakeAPI{t: t}
	ts := f.server()
	defer ts.Close()
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops:  []update.Op{{Kind: update.OpAdd, RR: mustRR(t, "host.example.com. 300 IN NAPTR 10 10 \"U\" \"E2U+sip\" \"\" target.example.com.")}},
	})
	if err == nil {
		t.Fatal("Apply succeeded, want unsupported-type error")
	}
	if len(f.creates) != 0 || len(f.deleted) != 0 {
		t.Fatal("unsupported update caused a mutation")
	}
}

func TestResponseBodyLimit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, maxResponseBody+1))
	}))
	defer ts.Close()
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{
		Zone: "example.com.", Ops: []update.Op{{Kind: update.OpAdd, RR: mustRR(t, "host.example.com. 300 IN A 192.0.2.1")}},
	})
	if err == nil {
		t.Fatal("Apply succeeded, want oversized-response error")
	}
}

func TestAPIErrorPreservesRequestMetadata(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-Id", "request-123")
		w.Header().Set("X-RateLimit-Reset", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(errorResponse{Status: "ERROR", Code: "RATE_LIMIT_EXCEEDED", Message: "slow down"})
	}))
	defer ts.Close()
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{
		Zone: "example.com.", Ops: []update.Op{{Kind: update.OpAdd, RR: mustRR(t, "host.example.com. 300 IN A 192.0.2.1")}},
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want APIError", err)
	}
	if apiErr.RequestID != "request-123" || apiErr.RateLimitReset != "60" || apiErr.HTTPStatus != http.StatusTooManyRequests {
		t.Errorf("APIError = %+v", apiErr)
	}
}

func TestApplyReportsPartialHTTPFailure(t *testing.T) {
	var creates int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/retrieve/"):
			_ = json.NewEncoder(w).Encode(retrieveResponse{Status: "SUCCESS"})
		case strings.Contains(r.URL.Path, "/create/"):
			creates++
			if creates == 2 {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(errorResponse{Status: "ERROR", Code: "UPSTREAM", Message: "failed"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "SUCCESS", "id": "1"})
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	defer ts.Close()
	err := newTestClient(t, ts).Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops: []update.Op{
			{Kind: update.OpAdd, RR: mustRR(t, "one.example.com. 300 IN A 192.0.2.1")},
			{Kind: update.OpAdd, RR: mustRR(t, "two.example.com. 300 IN A 192.0.2.2")},
		},
	})
	if err == nil {
		t.Fatal("Apply succeeded, want second-mutation failure")
	}
	if creates != 2 {
		t.Errorf("create attempts = %d, want 2", creates)
	}
}

func mustRR(t *testing.T, value string) dns.RR {
	t.Helper()
	rr, err := dns.New(value)
	if err != nil {
		t.Fatalf("dns.New(%q): %v", value, err)
	}
	return rr
}
