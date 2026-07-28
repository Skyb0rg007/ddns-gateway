// Package porkbun implements the dnsapi.Provider interface for the Porkbun DNS API.
// Reference: https://api.porkbun.com/api/json/v3
//
// Authentication:
//   - GET requests: X-API-Key and X-Secret-API-Key headers
//   - POST requests: "apikey" and "secretapikey" fields in the JSON body
package porkbun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

const defaultBaseURL = "https://api.porkbun.com/api/json/v3"
const maxResponseBody = 1 << 20

var supportedTypes = map[string]struct{}{
	"A": {}, "AAAA": {}, "MX": {}, "CNAME": {}, "TXT": {},
	"NS": {}, "SRV": {}, "TLSA": {}, "CAA": {}, "SSHFP": {}, "HTTPS": {},
	"SVCB": {},
}

// Client is a Porkbun DNS API client.
type Client struct {
	apiKey    string
	secretKey string
	baseURL   *url.URL
	http      *http.Client
	mu        sync.Mutex
}

// Apply serializes and applies a complete update batch. All operations are
// validated before the first mutation; Porkbun does not offer a transactional
// API, so an upstream failure can still leave a partially applied batch.
func (c *Client) Apply(ctx context.Context, upd *update.Update) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(upd.Ops) == 0 {
		return nil
	}
	for _, op := range upd.Ops {
		if err := validatePorkbunOperation(upd.Zone, op); err != nil {
			return err
		}
	}

	current, err := c.fetchAll(ctx, upd.Zone)
	if err != nil {
		return fmt.Errorf("porkbun: preflight retrieve: %w", err)
	}
	mutations, err := c.plan(upd, current)
	if err != nil {
		return err
	}
	digest := updateDigest(upd)
	for i, mutation := range mutations {
		if mutation.canceled {
			continue
		}
		idempotencyKey := fmt.Sprintf("ddns-gateway-%x-%d", digest, i)
		switch mutation.kind {
		case mutationCreate:
			endpoint := c.baseURL.JoinPath("dns", "create", upd.Zone)
			if err := c.post(ctx, endpoint, mutation.create, nil, idempotencyKey); err != nil {
				return fmt.Errorf("porkbun: create: %w", err)
			}
		case mutationDelete:
			if err := c.deleteByID(ctx, upd.Zone, mutation.id, idempotencyKey); err != nil {
				return fmt.Errorf("porkbun: delete: %w", err)
			}
		}
	}
	return nil
}

func validatePorkbunOperation(domain string, op update.Op) error {
	if _, err := subdomainOf(op.RR.Header().Name, domain); err != nil {
		return err
	}
	recordType := strings.ToUpper(dns.TypeToString[dns.RRToType(op.RR)])
	if op.Kind != update.OpDeleteName {
		if _, ok := supportedTypes[recordType]; !ok {
			return &dnsapi.ResponseError{
				Code: dns.RcodeNotImplemented,
				Err:  fmt.Errorf("porkbun: unsupported DNS record type %q", recordType),
			}
		}
	}
	if op.Kind == update.OpAdd {
		if _, err := createBody("", "", domain, op.RR); err != nil {
			return err
		}
	}
	return nil
}

type mutationKind uint8

const (
	mutationCreate mutationKind = iota
	mutationDelete
)

type mutation struct {
	kind     mutationKind
	create   createRequest
	id       string
	canceled bool
}

type logicalRecord struct {
	record         recordJSON
	createMutation int
	deleted        bool
}

func (c *Client) plan(upd *update.Update, current []recordJSON) ([]mutation, error) {
	records := make([]logicalRecord, len(current))
	for i, record := range current {
		records[i] = logicalRecord{record: record, createMutation: -1}
	}
	var mutations []mutation

	deleteRecord := func(record *logicalRecord) {
		if record.deleted {
			return
		}
		record.deleted = true
		if record.createMutation >= 0 {
			mutations[record.createMutation].canceled = true
			return
		}
		mutations = append(mutations, mutation{kind: mutationDelete, id: record.record.ID})
	}

	for _, op := range upd.Ops {
		name := dnsutil.Canonical(op.RR.Header().Name)
		recordType := strings.ToUpper(dns.TypeToString[dns.RRToType(op.RR)])
		switch op.Kind {
		case update.OpAdd:
			exists := false
			for i := range records {
				if records[i].deleted ||
					dnsutil.Canonical(records[i].record.Name) != name ||
					!strings.EqualFold(records[i].record.Type, recordType) {
					continue
				}
				equal, err := equivalentRecord(records[i].record, op.RR)
				if err != nil {
					return nil, fmt.Errorf("porkbun: parse existing record %s: %w", records[i].record.ID, err)
				}
				if equal {
					exists = true
					break
				}
			}
			if exists {
				continue
			}
			body, err := createBody(c.apiKey, c.secretKey, upd.Zone, op.RR)
			if err != nil {
				return nil, err
			}
			mutationIndex := len(mutations)
			mutations = append(mutations, mutation{kind: mutationCreate, create: body})
			records = append(records, logicalRecord{
				record: recordJSON{
					Name:    op.RR.Header().Name,
					Type:    recordType,
					Content: body.Content,
					TTL:     strconv.Itoa(body.TTL),
					Prio:    priorityString(recordType, body.Prio),
				},
				createMutation: mutationIndex,
			})
		case update.OpDeleteRecord:
			for i := range records {
				if records[i].deleted ||
					dnsutil.Canonical(records[i].record.Name) != name ||
					!strings.EqualFold(records[i].record.Type, recordType) {
					continue
				}
				equal, err := equivalentRecord(records[i].record, op.RR)
				if err != nil {
					return nil, fmt.Errorf("porkbun: parse existing record %s: %w", records[i].record.ID, err)
				}
				if equal {
					deleteRecord(&records[i])
				}
			}
		case update.OpDeleteRRSet:
			for i := range records {
				if !records[i].deleted &&
					dnsutil.Canonical(records[i].record.Name) == name &&
					strings.EqualFold(records[i].record.Type, recordType) {
					deleteRecord(&records[i])
				}
			}
		case update.OpDeleteName:
			for i := range records {
				if !records[i].deleted && dnsutil.Canonical(records[i].record.Name) == name {
					deleteRecord(&records[i])
				}
			}
		}
	}
	return mutations, nil
}

func updateDigest(upd *update.Update) [32]byte {
	var b strings.Builder
	b.WriteString(dnsutil.Canonical(upd.Zone))
	for _, op := range upd.Ops {
		fmt.Fprintf(&b, "\n%d\t%s", op.Kind, op.RR.String())
	}
	return sha256.Sum256([]byte(b.String()))
}

func createBody(apiKey, secretKey, domain string, rr dns.RR) (createRequest, error) {
	recordType := strings.ToUpper(dns.TypeToString[dns.RRToType(rr)])
	if _, ok := supportedTypes[recordType]; !ok {
		return createRequest{}, fmt.Errorf("porkbun: unsupported DNS record type %q", recordType)
	}
	subdomain, err := subdomainOf(rr.Header().Name, domain)
	if err != nil {
		return createRequest{}, err
	}
	ttl := uint64(rr.Header().TTL)
	if ttl > uint64(^uint(0)>>1) {
		return createRequest{}, fmt.Errorf("porkbun: TTL %d cannot be represented as an API integer", ttl)
	}
	prio, content, err := splitPriority(recordType, rrContent(rr))
	if err != nil {
		return createRequest{}, err
	}
	return createRequest{
		APIKey:    apiKey,
		SecretKey: secretKey,
		Type:      recordType,
		Name:      subdomain,
		Content:   content,
		TTL:       int(ttl),
		Prio:      prio,
	}, nil
}

func splitPriority(recordType, content string) (int, string, error) {
	if recordType != "MX" && recordType != "SRV" {
		return 0, content, nil
	}
	first, rest, ok := strings.Cut(content, " ")
	if !ok {
		return 0, "", fmt.Errorf("porkbun: %s content lacks a priority", recordType)
	}
	priority, err := strconv.ParseUint(first, 10, 16)
	if err != nil {
		return 0, "", fmt.Errorf("porkbun: invalid %s priority %q: %w", recordType, first, err)
	}
	return int(priority), rest, nil
}

func priorityString(recordType string, priority int) string {
	if recordType == "MX" || recordType == "SRV" {
		return strconv.Itoa(priority)
	}
	return ""
}

func equivalentRecord(record recordJSON, desired dns.RR) (bool, error) {
	existing, err := recordRR(record)
	if err != nil {
		return false, err
	}
	want := desired.Clone()
	want.Header().Class = dns.ClassINET
	want.Header().TTL = 0
	existing.Header().TTL = 0
	return dns.Compare(existing, want) == 0, nil
}

func recordRR(record recordJSON) (dns.RR, error) {
	content := joinPriority(record.Type, record.Prio, record.Content)
	line := fmt.Sprintf("%s %s IN %s %s", dnsutil.Fqdn(record.Name), defaultTTL(record.TTL), record.Type, content)
	rr, err := dns.New(line)
	if err != nil && strings.EqualFold(record.Type, "TXT") && !strings.HasPrefix(content, `"`) {
		line = fmt.Sprintf("%s %s IN TXT %s", dnsutil.Fqdn(record.Name), defaultTTL(record.TTL), strconv.Quote(content))
		rr, err = dns.New(line)
	}
	if err != nil {
		return nil, err
	}
	return rr, nil
}

func defaultTTL(ttl string) string {
	if ttl == "" {
		return "0"
	}
	return ttl
}

func rrContent(rr dns.RR) string {
	s := rr.String()
	for range 4 {
		if i := strings.IndexByte(s, '\t'); i >= 0 {
			s = s[i+1:]
		}
	}
	return s
}

// New returns a Client authenticated with the given API key and secret.
func New(apiKey, secretKey string) *Client {
	baseURL, _ := url.Parse(defaultBaseURL)
	return &Client{
		apiKey:    apiKey,
		secretKey: secretKey,
		baseURL:   baseURL,
		http:      &http.Client{Timeout: 30 * time.Second},
	}
}

// APIError represents an error response from the Porkbun API (HTTP 400).
type APIError struct {
	Code           string
	Message        string
	HTTPStatus     int
	RequestID      string
	RateLimitReset string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("porkbun: %s: %s%s", e.Code, e.Message, e.metadata())
	}
	return fmt.Sprintf("porkbun: %s%s", e.Message, e.metadata())
}

func (e *APIError) metadata() string {
	var fields []string
	if e.RequestID != "" {
		fields = append(fields, "request_id="+e.RequestID)
	}
	if e.RateLimitReset != "" {
		fields = append(fields, "rate_limit_reset="+e.RateLimitReset)
	}
	if len(fields) == 0 {
		return ""
	}
	return " (" + strings.Join(fields, " ") + ")"
}

// ---- wire types ----

type recordJSON struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Type    string `json:"type,omitempty"`
	Content string `json:"content,omitempty"`
	TTL     string `json:"ttl,omitempty"`
	Prio    string `json:"prio,omitempty"`
	Notes   string `json:"notes,omitempty"`
}

type retrieveResponse struct {
	Status  string       `json:"status"`
	Message string       `json:"message,omitempty"`
	Records []recordJSON `json:"records"`
}

type createRequest struct {
	APIKey    string `json:"apikey"`
	SecretKey string `json:"secretapikey"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	TTL       int    `json:"ttl,omitempty"`
	Prio      int    `json:"prio,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

type createResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	ID      string `json:"id"`
}

type deleteRequest struct {
	APIKey    string `json:"apikey"`
	SecretKey string `json:"secretapikey"`
}

type errorResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	Code    string `json:"code"`
}

type pingResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	YourIP  string `json:"yourIp"`
}

// ---- HTTP helpers ----

func (c *Client) get(ctx context.Context, endpoint *url.URL, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("X-Secret-API-Key", c.secretKey)
	return c.do(req, out)
}

func (c *Client) post(ctx context.Context, endpoint *url.URL, body, out any, idempotencyKey string) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxResponseBody {
		return fmt.Errorf("porkbun: response body exceeds %d bytes", maxResponseBody)
	}

	if resp.StatusCode != http.StatusOK {
		var e errorResponse
		if err := json.Unmarshal(body, &e); err != nil {
			return &APIError{
				HTTPStatus:     resp.StatusCode,
				Message:        fmt.Sprintf("HTTP %d with malformed error response", resp.StatusCode),
				RequestID:      resp.Header.Get("X-Request-Id"),
				RateLimitReset: resp.Header.Get("X-RateLimit-Reset"),
			}
		}
		return &APIError{
			Code:           e.Code,
			Message:        e.Message,
			HTTPStatus:     resp.StatusCode,
			RequestID:      resp.Header.Get("X-Request-Id"),
			RateLimitReset: resp.Header.Get("X-RateLimit-Reset"),
		}
	}

	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

// joinPriority reconstructs zone-file RDATA. Porkbun separates priority only
// for MX and SRV; leading fields on TXT, CAA, TLSA, and other types are content.
func joinPriority(recordType, priority, content string) string {
	if !strings.EqualFold(recordType, "MX") && !strings.EqualFold(recordType, "SRV") {
		return content
	}
	if priority == "" {
		priority = "0"
	}
	return priority + " " + content
}

// subdomainOf returns the subdomain portion of fqdn relative to domain.
//
//	subdomainOf("host.example.com.", "example.com") → "host"
//	subdomainOf("example.com.",      "example.com") → ""
func subdomainOf(fqdn, domain string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone := strings.TrimSuffix(strings.ToLower(domain), ".")
	if name == zone {
		return "", nil
	}
	if strings.HasSuffix(name, "."+zone) {
		return name[:len(name)-len(zone)-1], nil
	}
	return "", fmt.Errorf("porkbun: record name %q is outside domain %q", fqdn, domain)
}

func toRecords(recs []recordJSON) []dnsapi.Record {
	out := make([]dnsapi.Record, len(recs))
	for i, r := range recs {
		out[i] = dnsapi.Record{
			Name:    r.Name,
			Type:    r.Type,
			Content: joinPriority(r.Type, r.Prio, r.Content),
			TTL:     r.TTL,
		}
	}
	return out
}

// fetchAll returns all raw DNS records for domain.
func (c *Client) fetchAll(ctx context.Context, domain string) ([]recordJSON, error) {
	endpoint := c.baseURL.JoinPath("dns", "retrieve", domain)
	var resp retrieveResponse
	if err := c.get(ctx, endpoint, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// fetchByNameType returns raw records matching the given type and subdomain.
// subdomain is the relative label (e.g. "host"), not an FQDN; use "" for apex.
func (c *Client) fetchByNameType(ctx context.Context, domain, recordType, subdomain string) ([]recordJSON, error) {
	endpoint := c.baseURL.JoinPath("dns", "retrieveByNameType", domain, recordType)
	var resp retrieveResponse
	if subdomain != "" {
		endpoint = endpoint.JoinPath(subdomain)
	}
	if err := c.get(ctx, endpoint, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// deleteByID deletes the record with the given provider-assigned ID.
func (c *Client) deleteByID(ctx context.Context, domain, id, idempotencyKey string) error {
	endpoint := c.baseURL.JoinPath("dns", "delete", domain, id)
	body := deleteRequest{APIKey: c.apiKey, SecretKey: c.secretKey}
	return c.post(ctx, endpoint, body, nil, idempotencyKey)
}

// ---- dnsapi.Provider implementation ----

// AddRecord creates a new DNS record. Implements RFC 2136 §3.4.2.2.
func (c *Client) AddRecord(ctx context.Context, domain string, rec dnsapi.Record) error {
	rr, err := parseRecord(rec)
	if err != nil {
		return fmt.Errorf("porkbun: AddRecord: %w", err)
	}
	endpoint := c.baseURL.JoinPath("dns", "create", domain)
	body, err := createBody(c.apiKey, c.secretKey, domain, rr)
	if err != nil {
		return err
	}
	return c.post(ctx, endpoint, body, nil, "")
}

// DeleteRecord removes the specific RR matched by Name, Type, and Content.
// Implements RFC 2136 §3.4.2.5.
func (c *Client) DeleteRecord(ctx context.Context, domain string, rec dnsapi.Record) error {
	desired, err := parseRecord(rec)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteRecord: %w", err)
	}
	subdomain, err := subdomainOf(rec.Name, domain)
	if err != nil {
		return err
	}
	records, err := c.fetchByNameType(ctx, domain, rec.Type, subdomain)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteRecord: retrieve: %w", err)
	}
	for _, r := range records {
		equal, err := equivalentRecord(r, desired)
		if err != nil {
			return fmt.Errorf("porkbun: DeleteRecord: parse existing record: %w", err)
		}
		if equal {
			if err := c.deleteByID(ctx, domain, r.ID, ""); err != nil {
				return fmt.Errorf("porkbun: DeleteRecord: %w", err)
			}
		}
	}
	return nil
}

// DeleteRRSet removes all records of the given type at name.
// Implements RFC 2136 §3.4.2.4.
func (c *Client) DeleteRRSet(ctx context.Context, domain, name, recordType string) error {
	subdomain, err := subdomainOf(name, domain)
	if err != nil {
		return err
	}
	records, err := c.fetchByNameType(ctx, domain, recordType, subdomain)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteRRSet: retrieve: %w", err)
	}
	for _, r := range records {
		if err := c.deleteByID(ctx, domain, r.ID, ""); err != nil {
			return fmt.Errorf("porkbun: DeleteRRSet: %w", err)
		}
	}
	return nil
}

// DeleteName removes all records at name. Implements RFC 2136 §3.4.2.3.
func (c *Client) DeleteName(ctx context.Context, domain, name string) error {
	// Porkbun's retrieve endpoint reports the fully-qualified record name, so
	// match against that (normalized) rather than the bare subdomain label.
	target := strings.ToLower(strings.TrimSuffix(name, "."))
	records, err := c.fetchAll(ctx, domain)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteName: retrieve: %w", err)
	}
	for _, r := range records {
		if strings.EqualFold(strings.TrimSuffix(r.Name, "."), target) {
			if err := c.deleteByID(ctx, domain, r.ID, ""); err != nil {
				return fmt.Errorf("porkbun: DeleteName: %w", err)
			}
		}
	}
	return nil
}

func parseRecord(rec dnsapi.Record) (dns.RR, error) {
	line := fmt.Sprintf("%s %s IN %s %s", dnsutil.Fqdn(rec.Name), defaultTTL(rec.TTL), rec.Type, rec.Content)
	rr, err := dns.New(line)
	if err != nil {
		return nil, fmt.Errorf("parse record %q: %w", line, err)
	}
	return rr, nil
}

// Retrieve returns all DNS records for domain.
func (c *Client) Retrieve(ctx context.Context, domain string) ([]dnsapi.Record, error) {
	records, err := c.fetchAll(ctx, domain)
	if err != nil {
		return nil, err
	}
	return toRecords(records), nil
}
