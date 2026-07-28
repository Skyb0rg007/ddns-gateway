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

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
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

	case parts[1] == "retrieveByNameType" && r.Method == http.MethodGet:
		f.requireGetAuth(r)
		typ := parts[3]
		sub := ""
		if len(parts) >= 5 {
			sub = parts[4]
		}
		var out []recordJSON
		for _, rec := range f.records {
			if !strings.EqualFold(rec.Type, typ) {
				continue
			}
			recSubdomain, _ := subdomainOf(rec.Name, "example.com")
			if sub != "" && !strings.EqualFold(recSubdomain, sub) {
				continue
			}
			out = append(out, rec)
		}
		f.writeJSON(w, retrieveResponse{Status: "SUCCESS", Records: out})

	case parts[1] == "create" && r.Method == http.MethodPost:
		var body createRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.creates = append(f.creates, body)
		f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
		f.writeJSON(w, createResponse{Status: "SUCCESS", ID: "new-id"})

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

func TestRetrieve(t *testing.T) {
	f := &fakeAPI{t: t, records: []recordJSON{
		{ID: "1", Name: "host.example.com", Type: "A", Content: "10.0.0.1", TTL: "600"},
		{ID: "2", Name: "example.com", Type: "MX", Content: "mail.example.com", Prio: "10", TTL: "3600"},
	}}
	ts := f.server()
	defer ts.Close()

	recs, err := newTestClient(t, ts).Retrieve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	// MX content must be reconstructed with its priority prefix.
	var mx *dnsapi.Record
	for i := range recs {
		if recs[i].Type == "MX" {
			mx = &recs[i]
		}
	}
	if mx == nil {
		t.Fatal("MX record missing")
	}
	if mx.Content != "10 mail.example.com" {
		t.Errorf("MX content = %q, want %q", mx.Content, "10 mail.example.com")
	}
}

func TestAddRecordA(t *testing.T) {
	f := &fakeAPI{t: t}
	ts := f.server()
	defer ts.Close()

	err := newTestClient(t, ts).AddRecord(context.Background(), "example.com", dnsapi.Record{
		Name: "host.example.com.", Type: "A", Content: "10.0.0.1", TTL: "300",
	})
	if err != nil {
		t.Fatalf("AddRecord: %v", err)
	}
	if len(f.creates) != 1 {
		t.Fatalf("got %d create calls, want 1", len(f.creates))
	}
	got := f.creates[0]
	want := createRequest{APIKey: "ak", SecretKey: "sk", Type: "A", Name: "host", Content: "10.0.0.1", TTL: 300}
	if got != want {
		t.Errorf("create body = %+v, want %+v", got, want)
	}
}

func TestAddRecordMXSplitsPriority(t *testing.T) {
	f := &fakeAPI{t: t}
	ts := f.server()
	defer ts.Close()

	// Apex MX with a priority embedded in the zone-file content.
	err := newTestClient(t, ts).AddRecord(context.Background(), "example.com", dnsapi.Record{
		Name: "example.com.", Type: "MX", Content: "10 mail.example.com.",
	})
	if err != nil {
		t.Fatalf("AddRecord: %v", err)
	}
	got := f.creates[0]
	if got.Name != "" {
		t.Errorf("apex Name = %q, want empty", got.Name)
	}
	if got.Prio != 10 {
		t.Errorf("Prio = %d, want %d", got.Prio, 10)
	}
	if got.Content != "mail.example.com." {
		t.Errorf("Content = %q, want %q", got.Content, "mail.example.com.")
	}
}

func TestDeleteRecordMatchesContentOnly(t *testing.T) {
	f := &fakeAPI{t: t, records: []recordJSON{
		{ID: "1", Name: "host.example.com", Type: "A", Content: "10.0.0.1"},
		{ID: "2", Name: "host.example.com", Type: "A", Content: "10.0.0.2"},
	}}
	ts := f.server()
	defer ts.Close()

	err := newTestClient(t, ts).DeleteRecord(context.Background(), "example.com", dnsapi.Record{
		Name: "host.example.com.", Type: "A", Content: "10.0.0.1",
	})
	if err != nil {
		t.Fatalf("DeleteRecord: %v", err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "1" {
		t.Errorf("deleted = %v, want [1]", f.deleted)
	}
}

func TestDeleteRRSetDeletesAllOfType(t *testing.T) {
	f := &fakeAPI{t: t, records: []recordJSON{
		{ID: "1", Name: "host.example.com", Type: "A", Content: "10.0.0.1"},
		{ID: "2", Name: "host.example.com", Type: "A", Content: "10.0.0.2"},
		{ID: "3", Name: "host.example.com", Type: "AAAA", Content: "fd00::1"},
	}}
	ts := f.server()
	defer ts.Close()

	err := newTestClient(t, ts).DeleteRRSet(context.Background(), "example.com", "host.example.com.", "A")
	if err != nil {
		t.Fatalf("DeleteRRSet: %v", err)
	}
	if len(f.deleted) != 2 || !contains(f.deleted, "1") || !contains(f.deleted, "2") {
		t.Errorf("deleted = %v, want [1 2]", f.deleted)
	}
	if contains(f.deleted, "3") {
		t.Errorf("AAAA record (id 3) should not be deleted")
	}
}

func TestDeleteNameDeletesAllAtName(t *testing.T) {
	f := &fakeAPI{t: t, records: []recordJSON{
		{ID: "1", Name: "host.example.com", Type: "A", Content: "10.0.0.1"},
		{ID: "2", Name: "host.example.com", Type: "TXT", Content: `"hi"`},
		{ID: "3", Name: "other.example.com", Type: "A", Content: "10.0.0.9"},
	}}
	ts := f.server()
	defer ts.Close()

	err := newTestClient(t, ts).DeleteName(context.Background(), "example.com", "host.example.com.")
	if err != nil {
		t.Fatalf("DeleteName: %v", err)
	}
	if len(f.deleted) != 2 || !contains(f.deleted, "1") || !contains(f.deleted, "2") {
		t.Errorf("deleted = %v, want [1 2]", f.deleted)
	}
	if contains(f.deleted, "3") {
		t.Errorf("other.example.com (id 3) should not be deleted")
	}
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
	if _, err := newTestClient(t, ts).Retrieve(context.Background(), "example.com"); err == nil {
		t.Fatal("Retrieve succeeded, want oversized-response error")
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
	_, err := newTestClient(t, ts).Retrieve(context.Background(), "example.com")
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
			_ = json.NewEncoder(w).Encode(createResponse{Status: "SUCCESS", ID: "1"})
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

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
