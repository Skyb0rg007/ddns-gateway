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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Skyb0rg/authoritative-dns-proxy/internal/dnsapi"
)

const defaultBaseURL = "https://api.porkbun.com/api/json/v3"

// Client is a Porkbun DNS API client.
type Client struct {
	apiKey    string
	secretKey string
	baseURL   string
	http      *http.Client
}

// New returns a Client authenticated with the given API key and secret.
func New(apiKey, secretKey string) *Client {
	return &Client{
		apiKey:    apiKey,
		secretKey: secretKey,
		baseURL:   defaultBaseURL,
		http:      &http.Client{Timeout: 30 * time.Second},
	}
}

// APIError represents an error response from the Porkbun API (HTTP 400).
type APIError struct {
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("porkbun: %s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("porkbun: %s", e.Message)
}

// ---- wire types ----

type recordJSON struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     string `json:"ttl"`
	Prio    string `json:"prio"`
	Notes   string `json:"notes"`
}

type retrieveResponse struct {
	Status  string       `json:"status"`
	Records []recordJSON `json:"records"`
}

type createRequest struct {
	APIKey    string `json:"apikey"`
	SecretKey string `json:"secretapikey"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	TTL       string `json:"ttl,omitempty"`
	Prio      string `json:"prio,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

type createResponse struct {
	Status string `json:"status"`
	ID     string `json:"id"`
}

type deleteRequest struct {
	APIKey    string `json:"apikey"`
	SecretKey string `json:"secretapikey"`
}

type errorResponse struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

// ---- HTTP helpers ----

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("X-Secret-API-Key", c.secretKey)
	return c.do(req, out)
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusOK {
		var e errorResponse
		if err := json.Unmarshal(body, &e); err != nil {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
		}
		return &APIError{Code: e.Code, Message: e.Message}
	}

	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

// splitPrio splits a zone-file content string for MX or SRV records into its
// priority and remainder parts.
//
//	splitPrio("10 mail.example.com.")  → ("10", "mail.example.com.")
//	splitPrio("10 20 5060 sip.example.com.") → ("10", "20 5060 sip.example.com.")
//	splitPrio("192.0.2.1")            → ("", "192.0.2.1")  // no priority
func splitPrio(content string) (prio, rest string) {
	i := strings.IndexByte(content, ' ')
	if i < 0 {
		return "", content
	}
	return content[:i], content[i+1:]
}

// joinPrio reconstructs a zone-file content string from a Porkbun prio and
// content field. If prio is empty the content is returned as-is.
func joinPrio(prio, content string) string {
	if prio == "" {
		return content
	}
	return prio + " " + content
}

// subdomainOf returns the subdomain portion of fqdn relative to domain.
//
//	subdomainOf("host.example.com.", "example.com") → "host"
//	subdomainOf("example.com.",      "example.com") → ""
func subdomainOf(fqdn, domain string) string {
	name := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone := strings.TrimSuffix(strings.ToLower(domain), ".")
	if name == zone {
		return ""
	}
	if strings.HasSuffix(name, "."+zone) {
		return name[:len(name)-len(zone)-1]
	}
	return name
}

func toRecords(recs []recordJSON) []dnsapi.Record {
	out := make([]dnsapi.Record, len(recs))
	for i, r := range recs {
		out[i] = dnsapi.Record{
			Name:    r.Name,
			Type:    r.Type,
			Content: joinPrio(r.Prio, r.Content),
			TTL:     r.TTL,
		}
	}
	return out
}

// fetchAll returns all raw DNS records for domain.
func (c *Client) fetchAll(ctx context.Context, domain string) ([]recordJSON, error) {
	var resp retrieveResponse
	if err := c.get(ctx, "/dns/retrieve/"+domain, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// fetchByNameType returns raw records matching the given type and subdomain.
// subdomain is the relative label (e.g. "host"), not an FQDN; use "" for apex.
func (c *Client) fetchByNameType(ctx context.Context, domain, recordType, subdomain string) ([]recordJSON, error) {
	var resp retrieveResponse
	path := "/dns/retrieveByNameType/" + domain + "/" + recordType
	if subdomain != "" {
		path += "/" + subdomain
	}
	if err := c.get(ctx, path, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// deleteByID deletes the record with the given provider-assigned ID.
func (c *Client) deleteByID(ctx context.Context, domain, id string) error {
	body := deleteRequest{APIKey: c.apiKey, SecretKey: c.secretKey}
	return c.post(ctx, "/dns/delete/"+domain+"/"+id, body, nil)
}

// ---- dnsapi.Provider implementation ----

// AddRecord creates a new DNS record. Implements RFC 2136 §3.4.2.2.
func (c *Client) AddRecord(ctx context.Context, domain string, rec dnsapi.Record) error {
	prio, content := splitPrio(rec.Content)
	body := createRequest{
		APIKey:    c.apiKey,
		SecretKey: c.secretKey,
		Type:      rec.Type,
		Name:      subdomainOf(rec.Name, domain),
		Content:   content,
		TTL:       rec.TTL,
		Prio:      prio,
	}
	return c.post(ctx, "/dns/create/"+domain, body, nil)
}

// DeleteRecord removes the specific RR matched by Name, Type, and Content.
// Implements RFC 2136 §3.4.2.5.
func (c *Client) DeleteRecord(ctx context.Context, domain string, rec dnsapi.Record) error {
	subdomain := subdomainOf(rec.Name, domain)
	records, err := c.fetchByNameType(ctx, domain, rec.Type, subdomain)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteRecord: retrieve: %w", err)
	}
	for _, r := range records {
		if joinPrio(r.Prio, r.Content) == rec.Content {
			if err := c.deleteByID(ctx, domain, r.ID); err != nil {
				return fmt.Errorf("porkbun: DeleteRecord: %w", err)
			}
		}
	}
	return nil
}

// DeleteRRSet removes all records of the given type at name.
// Implements RFC 2136 §3.4.2.4.
func (c *Client) DeleteRRSet(ctx context.Context, domain, name, recordType string) error {
	subdomain := subdomainOf(name, domain)
	records, err := c.fetchByNameType(ctx, domain, recordType, subdomain)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteRRSet: retrieve: %w", err)
	}
	for _, r := range records {
		if err := c.deleteByID(ctx, domain, r.ID); err != nil {
			return fmt.Errorf("porkbun: DeleteRRSet: %w", err)
		}
	}
	return nil
}

// DeleteName removes all records at name. Implements RFC 2136 §3.4.2.3.
func (c *Client) DeleteName(ctx context.Context, domain, name string) error {
	subdomain := subdomainOf(name, domain)
	records, err := c.fetchAll(ctx, domain)
	if err != nil {
		return fmt.Errorf("porkbun: DeleteName: retrieve: %w", err)
	}
	for _, r := range records {
		if strings.EqualFold(r.Name, subdomain) {
			if err := c.deleteByID(ctx, domain, r.ID); err != nil {
				return fmt.Errorf("porkbun: DeleteName: %w", err)
			}
		}
	}
	return nil
}

// Retrieve returns all DNS records for domain.
func (c *Client) Retrieve(ctx context.Context, domain string) ([]dnsapi.Record, error) {
	var resp retrieveResponse
	if err := c.get(ctx, "/dns/retrieve/"+domain, &resp); err != nil {
		return nil, err
	}
	return toRecords(resp.Records), nil
}

// ---- Porkbun-specific methods (not part of dnsapi.Provider) ----

// RetrieveByID returns the record with the given provider-assigned ID.
func (c *Client) RetrieveByID(ctx context.Context, domain, id string) ([]dnsapi.Record, error) {
	var resp retrieveResponse
	if err := c.get(ctx, "/dns/retrieve/"+domain+"/"+id, &resp); err != nil {
		return nil, err
	}
	return toRecords(resp.Records), nil
}

// RetrieveByNameType returns records of the given DNS type for domain.
func (c *Client) RetrieveByNameType(ctx context.Context, domain, recordType string) ([]dnsapi.Record, error) {
	var resp retrieveResponse
	if err := c.get(ctx, "/dns/retrieveByNameType/"+domain+"/"+recordType, &resp); err != nil {
		return nil, err
	}
	return toRecords(resp.Records), nil
}

// Edit replaces the fields of the record identified by id.
func (c *Client) Edit(ctx context.Context, domain, id string, rec dnsapi.Record) error {
	prio, content := splitPrio(rec.Content)
	body := createRequest{
		APIKey:    c.apiKey,
		SecretKey: c.secretKey,
		Type:      rec.Type,
		Name:      subdomainOf(rec.Name, domain),
		Content:   content,
		TTL:       rec.TTL,
		Prio:      prio,
	}
	return c.post(ctx, "/dns/create/"+domain+"/"+id, body, nil)
}
