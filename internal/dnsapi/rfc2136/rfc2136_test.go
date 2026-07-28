package rfc2136_test

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/rfc2136"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// upstream is a mock RFC 2136 server that records the last UPDATE it received.
// If secret is set, it verifies the request's TSIG and signs its reply.
type upstream struct {
	mu     sync.Mutex
	last   *dns.Msg
	secret []byte
}

func (u *upstream) snapshot() *dns.Msg {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

func (u *upstream) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
	if err := r.Unpack(); err != nil {
		return
	}
	u.mu.Lock()
	u.last = r
	u.mu.Unlock()

	resp := new(dns.Msg)
	resp.ID = r.ID
	resp.Opcode = r.Opcode
	resp.Response = true
	resp.Rcode = dns.RcodeSuccess

	if u.secret != nil {
		var keyName, algo string
		for _, rr := range r.Pseudo {
			if t, ok := rr.(*dns.TSIG); ok {
				keyName = t.Header().Name
				algo = t.Algorithm
			}
		}
		opts := &dns.TSIGOption{}
		reqMAC := ""
		if err := dns.TSIGVerify(r, dns.HmacTSIG{Secret: u.secret}, opts); err != nil {
			resp.Rcode = dns.RcodeNotAuth
		} else {
			reqMAC = opts.RequestMAC
		}
		resp.Pseudo = append(resp.Pseudo, dns.NewTSIG(keyName, algo, 300))
		if err := dns.TSIGSign(resp, dns.HmacTSIG{Secret: u.secret}, &dns.TSIGOption{RequestMAC: reqMAC}); err != nil {
			return
		}
	}
	_, _ = resp.WriteTo(w)
}

func startUpstream(t *testing.T, u *upstream) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := dns.NewServeMux()
	mux.Handle(".", u)
	srv := dns.NewServer()
	srv.Listener = ln
	srv.Handler = mux
	srv.MsgAcceptFunc = func(m *dns.Msg) dns.MsgAcceptAction {
		if m.Opcode == dns.OpcodeUpdate {
			return dns.MsgAccept
		}
		return dns.DefaultMsgAcceptFunc(m)
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func(context.Context) { close(started) }
	go func() { _ = srv.ListenAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream server did not start")
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return ln.Addr().String()
}

// TestBuildsUpdateMessages drives each provider method (without TSIG) and
// asserts the resulting RFC 2136 Update section is correctly formed.
func TestBuildsUpdateMessages(t *testing.T) {
	u := &upstream{}
	addr := startUpstream(t, u)
	t.Setenv("DNSUPDATE_NAMESERVER", addr)
	t.Setenv("DNSUPDATE_TSIG_KEY", "")
	t.Setenv("DNSUPDATE_TSIG_SECRET", "")

	c, err := rfc2136.NewFromEnv()
	if err != nil {
		t.Fatalf("NewFromEnv: %v", err)
	}
	ctx := context.Background()

	t.Run("AddRecord", func(t *testing.T) {
		if err := c.AddRecord(ctx, "example.com", dnsapi.Record{
			Name: "host.example.com.", Type: "A", Content: "10.0.0.1", TTL: "300",
		}); err != nil {
			t.Fatalf("AddRecord: %v", err)
		}
		rr := singleUpdateRR(t, u)
		if got := rr.Header().Name; got != "host.example.com." {
			t.Errorf("name = %q", got)
		}
		if got := dns.RRToType(rr); got != dns.TypeA {
			t.Errorf("type = %s, want A", dns.TypeToString[got])
		}
		if got := rr.Header().Class; got != dns.ClassINET {
			t.Errorf("class = %d, want INET (add)", got)
		}
		if got := rr.Header().TTL; got != 300 {
			t.Errorf("ttl = %d, want 300", got)
		}
		if !strings.Contains(rr.String(), "10.0.0.1") {
			t.Errorf("rdata missing address: %s", rr.String())
		}
		if got := u.snapshot().Question[0].Header().Name; got != "example.com." {
			t.Errorf("zone = %q, want example.com.", got)
		}
	})

	t.Run("DeleteRecord", func(t *testing.T) {
		if err := c.DeleteRecord(ctx, "example.com", dnsapi.Record{
			Name: "host.example.com.", Type: "A", Content: "10.0.0.1",
		}); err != nil {
			t.Fatalf("DeleteRecord: %v", err)
		}
		rr := singleUpdateRR(t, u)
		if got := rr.Header().Class; got != dns.ClassNONE { // RFC 2136 §3.4.2.4
			t.Errorf("class = %d, want NONE (delete one RR)", got)
		}
		if got := rr.Header().TTL; got != 0 {
			t.Errorf("ttl = %d, want 0", got)
		}
	})

	t.Run("DeleteRRSet", func(t *testing.T) {
		if err := c.DeleteRRSet(ctx, "example.com", "host.example.com.", "A"); err != nil {
			t.Fatalf("DeleteRRSet: %v", err)
		}
		rr := singleUpdateRR(t, u)
		if got := rr.Header().Class; got != dns.ClassANY { // RFC 2136 §3.4.2.3
			t.Errorf("class = %d, want ANY (delete RRset)", got)
		}
		if got := dns.RRToType(rr); got != dns.TypeA {
			t.Errorf("type = %s, want A", dns.TypeToString[got])
		}
		if got := rr.Header().TTL; got != 0 {
			t.Errorf("ttl = %d, want 0", got)
		}
	})

	t.Run("DeleteName", func(t *testing.T) {
		if err := c.DeleteName(ctx, "example.com", "host.example.com."); err != nil {
			t.Fatalf("DeleteName: %v", err)
		}
		rr := singleUpdateRR(t, u)
		if got := rr.Header().Class; got != dns.ClassANY {
			t.Errorf("class = %d, want ANY (delete name)", got)
		}
		if got := dns.RRToType(rr); got != dns.TypeANY { // RFC 2136 §3.4.2.2
			t.Errorf("type = %s, want ANY", dns.TypeToString[got])
		}
	})
}

// TestTSIGRoundTrip confirms a TSIG-configured client signs requests acceptably
// to the upstream and verifies the upstream's signed reply (AddRecord returns
// nil only if both the request and the reply TSIG validate).
func TestTSIGRoundTrip(t *testing.T) {
	secret := []byte("a-sufficiently-long-tsig-secret-value")
	u := &upstream{secret: secret}
	addr := startUpstream(t, u)

	t.Setenv("DNSUPDATE_NAMESERVER", addr)
	t.Setenv("DNSUPDATE_TSIG_KEY", "mykey")
	t.Setenv("DNSUPDATE_TSIG_SECRET", base64.StdEncoding.EncodeToString(secret))
	t.Setenv("DNSUPDATE_TSIG_ALGORITHM", "hmac-sha256.")

	c, err := rfc2136.NewFromEnv()
	if err != nil {
		t.Fatalf("NewFromEnv: %v", err)
	}

	if err := c.AddRecord(context.Background(), "example.com", dnsapi.Record{
		Name: "host.example.com.", Type: "TXT", Content: `"hello"`, TTL: "60",
	}); err != nil {
		t.Fatalf("AddRecord with TSIG: %v", err)
	}

	hasTSIG := false
	for _, rr := range u.snapshot().Pseudo {
		if _, ok := rr.(*dns.TSIG); ok {
			hasTSIG = true
		}
	}
	if !hasTSIG {
		t.Error("request did not carry a TSIG record")
	}
}

func TestApplyForwardsBatchInOneTransaction(t *testing.T) {
	u := &upstream{}
	addr := startUpstream(t, u)
	t.Setenv("DNSUPDATE_NAMESERVER", addr)
	t.Setenv("DNSUPDATE_TSIG_KEY", "")
	t.Setenv("DNSUPDATE_TSIG_SECRET", "")
	t.Setenv("DNSUPDATE_TSIG_ALGORITHM", "")

	c, err := rfc2136.NewFromEnv()
	if err != nil {
		t.Fatalf("NewFromEnv: %v", err)
	}
	deleteRR := mustRR(t, "host.example.com. 0 IN A 192.0.2.1")
	deleteRR.Header().Class = dns.ClassNONE
	addRR := mustRR(t, "host.example.com. 300 IN A 192.0.2.2")
	err = c.Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops: []update.Op{
			{Kind: update.OpDeleteRecord, RR: deleteRR},
			{Kind: update.OpAdd, RR: addRR},
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := len(u.snapshot().Ns); got != 2 {
		t.Fatalf("upstream update records = %d, want 2", got)
	}
}

func TestNewFromEnvRejectsPartialOrWeakTSIG(t *testing.T) {
	cases := []struct {
		name      string
		key       string
		secret    string
		algorithm string
	}{
		{name: "key only", key: "key"},
		{name: "secret only", secret: base64.StdEncoding.EncodeToString([]byte("secret"))},
		{name: "algorithm only", algorithm: dns.HmacSHA256},
		{
			name:      "weak algorithm",
			key:       "key",
			secret:    base64.StdEncoding.EncodeToString([]byte("secret")),
			algorithm: dns.HmacSHA1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DNSUPDATE_NAMESERVER", "127.0.0.1:53")
			t.Setenv("DNSUPDATE_TSIG_KEY", tc.key)
			t.Setenv("DNSUPDATE_TSIG_SECRET", tc.secret)
			t.Setenv("DNSUPDATE_TSIG_ALGORITHM", tc.algorithm)
			if _, err := rfc2136.NewFromEnv(); err == nil {
				t.Fatal("NewFromEnv succeeded, want error")
			}
		})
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

func singleUpdateRR(t *testing.T, u *upstream) dns.RR {
	t.Helper()
	m := u.snapshot()
	if m == nil {
		t.Fatal("upstream received no message")
	}
	if len(m.Ns) != 1 {
		t.Fatalf("update section has %d RRs, want 1", len(m.Ns))
	}
	return m.Ns[0]
}
