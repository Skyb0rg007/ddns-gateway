package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/Skyb0rg007/ddns-gateway/internal/config"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

var testSecret = []byte("test-secret-0123456789-abcdef")

func testConfig() *config.Config {
	return &config.Config{
		Zones: []string{"example.com."},
		TSIGs: map[string]config.TSIG{
			"key1.": {Secret: testSecret, Algorithm: dns.HmacSHA256},
		},
		Rules: []config.Rule{
			{Key: "key1", Name: "foo.example.com", Types: []string{"A", "AAAA"}, Actions: []string{"add"}},
			{Key: "key1", Name: "foo.example.com", Types: []string{"ANY"}, Actions: []string{"delete"}},
		},
	}
}

// recordingProvider records every operation it is asked to perform. If err is
// set, every operation returns it.
type recordingProvider struct {
	mu    sync.Mutex
	calls []recordedCall
	err   error
}

type recordedCall struct {
	Op     string
	Domain string
	Rec    dnsapi.Record
	Name   string
	Type   string
}

func (p *recordingProvider) Apply(ctx context.Context, upd *update.Update) error {
	for _, op := range upd.Ops {
		hdr := op.RR.Header()
		typ := dns.TypeToString[dns.RRToType(op.RR)]
		rec := dnsapi.Record{Name: hdr.Name, Type: typ, Content: testRRContent(op.RR)}
		if op.Kind == update.OpAdd {
			rec.TTL = strconv.FormatUint(uint64(hdr.TTL), 10)
		}
		var err error
		switch op.Kind {
		case update.OpAdd:
			err = p.AddRecord(ctx, upd.Zone, rec)
		case update.OpDeleteRecord:
			err = p.DeleteRecord(ctx, upd.Zone, rec)
		case update.OpDeleteRRSet:
			err = p.DeleteRRSet(ctx, upd.Zone, hdr.Name, typ)
		case update.OpDeleteName:
			err = p.DeleteName(ctx, upd.Zone, hdr.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *recordingProvider) add(c recordedCall) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, c)
	return p.err
}

func (p *recordingProvider) snapshot() []recordedCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]recordedCall(nil), p.calls...)
}

func (p *recordingProvider) AddRecord(_ context.Context, domain string, rec dnsapi.Record) error {
	return p.add(recordedCall{Op: "Add", Domain: domain, Rec: rec})
}
func (p *recordingProvider) DeleteRecord(_ context.Context, domain string, rec dnsapi.Record) error {
	return p.add(recordedCall{Op: "DeleteRecord", Domain: domain, Rec: rec})
}
func (p *recordingProvider) DeleteRRSet(_ context.Context, domain, name, t string) error {
	return p.add(recordedCall{Op: "DeleteRRSet", Domain: domain, Name: name, Type: t})
}
func (p *recordingProvider) DeleteName(_ context.Context, domain, name string) error {
	return p.add(recordedCall{Op: "DeleteName", Domain: domain, Name: name})
}
func (p *recordingProvider) Retrieve(_ context.Context, _ string) ([]dnsapi.Record, error) {
	return nil, nil
}

// startServer launches the update handler on a random UDP port and returns its
// address.
func startServer(t *testing.T, cfg *config.Config, prov dnsapi.Provider) string {
	return startServerWithSemaphore(t, cfg, prov, nil)
}

func startServerWithSemaphore(t *testing.T, cfg *config.Config, prov dnsapi.Provider, sem chan struct{}) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h := &updateHandler{keys: cfg.TSIGKeys(), cfg: cfg, provider: prov, sem: sem}
	mux := dns.NewServeMux()
	for _, z := range cfg.Zones {
		mux.Handle(z, h)
	}
	srv := dns.NewServer()
	srv.PacketConn = pc
	srv.Handler = mux
	srv.MsgAcceptFunc = acceptUpdate
	started := make(chan struct{})
	srv.NotifyStartedFunc = func(context.Context) { close(started) }
	go func() { _ = srv.ListenAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("UDP server did not start")
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return pc.LocalAddr().String()
}

func startTCPServer(t *testing.T, cfg *config.Config, prov dnsapi.Provider) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h := &updateHandler{keys: cfg.TSIGKeys(), cfg: cfg, provider: prov}
	mux := dns.NewServeMux()
	for _, z := range cfg.Zones {
		mux.Handle(z, h)
	}
	srv := newServer(mux)
	srv.Listener = ln
	started := make(chan struct{})
	srv.NotifyStartedFunc = func(context.Context) { close(started) }
	go func() { _ = srv.ListenAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("TCP server did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return ln.Addr().String()
}

func newUpdate(zone string) *dns.Msg {
	m := dns.NewMsg(dnsutil.Fqdn(zone), dns.TypeSOA)
	m.Opcode = dns.OpcodeUpdate
	return m
}

// exchange signs m with the given key (when keyName != "") and sends it. It
// returns the reply and the request MAC (for verifying a signed reply).
func exchange(t *testing.T, addr string, m *dns.Msg, keyName string, secret []byte) (*dns.Msg, string) {
	return exchangeNetwork(t, "udp", addr, m, keyName, secret)
}

func exchangeNetwork(t *testing.T, network, addr string, m *dns.Msg, keyName string, secret []byte) (*dns.Msg, string) {
	t.Helper()
	var reqMAC string
	if keyName != "" {
		m.Pseudo = append(m.Pseudo, dns.NewTSIG(dnsutil.Fqdn(keyName), dns.HmacSHA256, 300))
		opts := &dns.TSIGOption{}
		if err := dns.TSIGSign(m, dns.HmacTSIG{Secret: secret}, opts); err != nil {
			t.Fatalf("TSIGSign: %v", err)
		}
		reqMAC = opts.RequestMAC
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := dns.Exchange(ctx, m, network, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return r, reqMAC
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.New(s)
	if err != nil {
		t.Fatalf("parse RR %q: %v", s, err)
	}
	return rr
}

func testRRContent(rr dns.RR) string {
	s := rr.String()
	for range 4 {
		if i := strings.IndexByte(s, '\t'); i >= 0 {
			s = s[i+1:]
		}
	}
	return s
}

func deleteName(name string) dns.RR {
	return &dns.ANY{Hdr: dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassANY}}
}

func deleteRRSet(t *testing.T, name, typ string) dns.RR {
	t.Helper()
	rrType := dns.StringToType[typ]
	return &dns.RFC3597{
		Hdr:     dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassANY},
		RFC3597: rdata.RFC3597{RRType: rrType},
	}
}

func deleteRecord(t *testing.T, line string) dns.RR {
	t.Helper()
	rr := mustRR(t, line)
	h := rr.Header()
	h.Class = dns.ClassNONE
	h.TTL = 0
	return rr
}

func replyTSIGError(r *dns.Msg) (uint16, bool) {
	for _, rr := range r.Pseudo {
		if t, ok := rr.(*dns.TSIG); ok {
			return t.Error, true
		}
	}
	return 0, false
}

func TestServerAddSuccess(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
	r, reqMAC := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
	}
	// The successful reply must be TSIG-signed and verifiable.
	if err := dns.TSIGVerify(r, dns.HmacTSIG{Secret: testSecret}, &dns.TSIGOption{RequestMAC: reqMAC}); err != nil {
		t.Fatalf("reply TSIG verify: %v", err)
	}

	calls := prov.snapshot()
	if len(calls) != 1 || calls[0].Op != "Add" {
		t.Fatalf("calls = %+v, want one Add", calls)
	}
	c := calls[0]
	if c.Domain != "example.com." || c.Rec.Name != "foo.example.com." || c.Rec.Type != "A" ||
		c.Rec.Content != "10.0.0.1" || c.Rec.TTL != "300" {
		t.Errorf("Add call = %+v", c)
	}
}

func TestServerDeleteThenAddDispatchesInOrder(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, deleteName("foo.example.com"))
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
	}
	calls := prov.snapshot()
	if len(calls) != 2 || calls[0].Op != "DeleteName" || calls[1].Op != "Add" {
		t.Fatalf("calls = %+v, want DeleteName then Add", calls)
	}
	if calls[0].Name != "foo.example.com." {
		t.Errorf("DeleteName name = %q", calls[0].Name)
	}
}

func TestServerDeleteRRSet(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, deleteRRSet(t, "foo.example.com", "A"))
	r, _ := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s", dns.RcodeToString[r.Rcode])
	}
	calls := prov.snapshot()
	if len(calls) != 1 || calls[0].Op != "DeleteRRSet" || calls[0].Type != "A" {
		t.Fatalf("calls = %+v, want one DeleteRRSet A", calls)
	}
}

func TestServerDeleteRecord(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, deleteRecord(t, "foo.example.com. 0 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s", dns.RcodeToString[r.Rcode])
	}
	calls := prov.snapshot()
	if len(calls) != 1 || calls[0].Op != "DeleteRecord" {
		t.Fatalf("calls = %+v, want one DeleteRecord", calls)
	}
	if calls[0].Rec.Content != "10.0.0.1" {
		t.Errorf("DeleteRecord content = %q", calls[0].Rec.Content)
	}
}

func TestServerUnknownKey(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "key2", testSecret) // key2 is not configured

	if r.Rcode != dns.RcodeNotAuth {
		t.Fatalf("rcode = %s, want NOTAUTH", dns.RcodeToString[r.Rcode])
	}
	if code, ok := replyTSIGError(r); !ok || code != dns.RcodeBadKey {
		t.Errorf("TSIG error = %d (present=%v), want BADKEY (%d)", code, ok, dns.RcodeBadKey)
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerBadSignature(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "key1", []byte("the-wrong-secret"))

	if r.Rcode != dns.RcodeNotAuth {
		t.Fatalf("rcode = %s, want NOTAUTH", dns.RcodeToString[r.Rcode])
	}
	if code, ok := replyTSIGError(r); !ok || code != dns.RcodeBadSig {
		t.Errorf("TSIG error = %d (present=%v), want BADSIG (%d)", code, ok, dns.RcodeBadSig)
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerUnauthorizedType(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	// key1 may add A/AAAA at foo, but not TXT.
	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, `foo.example.com. 300 IN TXT "nope"`))
	r, _ := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerUnknownZone(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("other.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.other.com. 300 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerProviderErrorIsServFail(t *testing.T) {
	prov := &recordingProvider{err: errors.New("backend boom")}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "key1", testSecret)

	if r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
	}
}

func TestServerUnsignedUpdateIsRejected(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)

	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
	r, _ := exchange(t, addr, m, "", nil) // no TSIG

	if r.Rcode != dns.RcodeNotAuth {
		t.Fatalf("rcode = %s, want NOTAUTH", dns.RcodeToString[r.Rcode])
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerRejectsPrerequisites(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)
	m := newUpdate("example.com.")
	m.Answer = append(m.Answer, mustRR(t, "foo.example.com. 0 IN A 10.0.0.1"))
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.2"))

	r, _ := exchange(t, addr, m, "key1", testSecret)
	if r.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("rcode = %s, want NOTIMPL", dns.RcodeToString[r.Rcode])
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerRejectsOutOfZoneOwner(t *testing.T) {
	prov := &recordingProvider{}
	addr := startServer(t, testConfig(), prov)
	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.other.test. 300 IN A 10.0.0.1"))

	r, _ := exchange(t, addr, m, "key1", testSecret)
	if r.Rcode != dns.RcodeNotZone {
		t.Fatalf("rcode = %s, want NOTZONE", dns.RcodeToString[r.Rcode])
	}
	if calls := prov.snapshot(); len(calls) != 0 {
		t.Errorf("provider was called %d times, want 0", len(calls))
	}
}

func TestServerTCPUpdate(t *testing.T) {
	prov := &recordingProvider{}
	addr := startTCPServer(t, testConfig(), prov)
	m := newUpdate("example.com.")
	m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))

	r, _ := exchangeNetwork(t, "tcp", addr, m, "key1", testSecret)
	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
	}
	if calls := prov.snapshot(); len(calls) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(calls))
	}
}

func TestRequestTSIGRejectsDuplicates(t *testing.T) {
	m := newUpdate("example.com.")
	m.Pseudo = append(m.Pseudo,
		dns.NewTSIG("key1.", dns.HmacSHA256, 300),
		dns.NewTSIG("key1.", dns.HmacSHA256, 300),
	)
	if _, err := requestTSIG(m); err == nil {
		t.Fatal("requestTSIG accepted duplicate TSIG records")
	}
}

func TestRequestTSIGMustBeLast(t *testing.T) {
	m := newUpdate("example.com.")
	m.Pseudo = append(m.Pseudo,
		dns.NewTSIG("key1.", dns.HmacSHA256, 300),
		&dns.OPT{},
	)
	if _, err := requestTSIG(m); err == nil {
		t.Fatal("requestTSIG accepted a non-final TSIG record")
	}
}

type blockingProvider struct {
	entered chan struct{}
	release chan struct{}
}

func (p *blockingProvider) Apply(ctx context.Context, _ *update.Update) error {
	select {
	case p.entered <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *blockingProvider) Retrieve(context.Context, string) ([]dnsapi.Record, error) {
	return nil, nil
}

func TestServerBoundsProviderConcurrency(t *testing.T) {
	prov := &blockingProvider{entered: make(chan struct{}, 1), release: make(chan struct{})}
	addr := startServerWithSemaphore(t, testConfig(), prov, make(chan struct{}, 1))
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		m := newUpdate("example.com.")
		m.Ns = append(m.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.1"))
		_, _ = exchange(t, addr, m, "key1", testSecret)
	}()
	select {
	case <-prov.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first update did not enter provider")
	}

	second := newUpdate("example.com.")
	second.Ns = append(second.Ns, mustRR(t, "foo.example.com. 300 IN A 10.0.0.2"))
	reply, _ := exchange(t, addr, second, "key1", testSecret)
	if reply.Rcode != dns.RcodeServerFailure {
		t.Errorf("second update rcode = %s, want SERVFAIL", dns.RcodeToString[reply.Rcode])
	}
	close(prov.release)
	select {
	case <-firstDone:
	case <-time.After(5 * time.Second):
		t.Fatal("first update did not finish")
	}
}
