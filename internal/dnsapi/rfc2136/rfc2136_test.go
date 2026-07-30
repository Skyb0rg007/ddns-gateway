package rfc2136_test

import (
	"context"
	"encoding/base64"
	"net"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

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

// TestTSIGRoundTrip confirms a TSIG-configured client signs requests acceptably
// to the upstream and verifies the upstream's signed reply (Apply returns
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

	if err := c.Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops:  []update.Op{{Kind: update.OpAdd, RR: mustRR(t, `host.example.com. 60 IN TXT "hello"`)}},
	}); err != nil {
		t.Fatalf("Apply with TSIG: %v", err)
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
	add := mustRR(t, "host.example.com. 300 IN A 192.0.2.2")
	deleteRecord := mustRR(t, "host.example.com. 0 IN A 192.0.2.1")
	deleteRecord.Header().Class = dns.ClassNONE
	// A valid RRset deletion decodes as an empty typed record. It cannot be
	// packed directly, so the provider must canonicalize it.
	deleteSet := &dns.A{Hdr: dns.Header{Name: "host.example.com.", Class: dns.ClassANY}}
	deleteName := &dns.ANY{Hdr: dns.Header{Name: "host.example.com.", Class: dns.ClassANY}}
	err = c.Apply(context.Background(), &update.Update{
		Zone: "example.com.",
		Ops: []update.Op{
			{Kind: update.OpAdd, RR: add},
			{Kind: update.OpDeleteRecord, RR: deleteRecord},
			{Kind: update.OpDeleteRRSet, RR: deleteSet},
			{Kind: update.OpDeleteName, RR: deleteName},
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	msg := u.snapshot()
	if got := len(msg.Ns); got != 4 {
		t.Fatalf("upstream update records = %d, want 4", got)
	}
	if got := msg.Question[0].Header().Name; got != "example.com." {
		t.Errorf("zone = %q, want example.com.", got)
	}
	for i, want := range []struct {
		class uint16
		typ   uint16
	}{
		{dns.ClassINET, dns.TypeA},
		{dns.ClassNONE, dns.TypeA},
		{dns.ClassANY, dns.TypeA},
		{dns.ClassANY, dns.TypeANY},
	} {
		if got := msg.Ns[i].Header().Class; got != want.class {
			t.Errorf("operation %d class = %d, want %d", i, got, want.class)
		}
		if got := dns.RRToType(msg.Ns[i]); got != want.typ {
			t.Errorf("operation %d type = %d, want %d", i, got, want.typ)
		}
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
