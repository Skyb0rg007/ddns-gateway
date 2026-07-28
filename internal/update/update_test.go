package update

import (
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

func testMessage(t *testing.T, updateRRs ...dns.RR) *dns.Msg {
	t.Helper()
	m := dns.NewMsg("example.com.", dns.TypeSOA)
	m.Opcode = dns.OpcodeUpdate
	m.Ns = append(m.Ns, updateRRs...)
	if err := m.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	decoded := new(dns.Msg)
	decoded.Data = append([]byte(nil), m.Data...)
	if err := decoded.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return decoded
}

func testRR(t *testing.T, value string) dns.RR {
	t.Helper()
	rr, err := dns.New(value)
	if err != nil {
		t.Fatalf("dns.New(%q): %v", value, err)
	}
	return rr
}

func emptyRR(name string, class, rrType uint16) dns.RR {
	return &dns.RFC3597{
		Hdr:     dns.Header{Name: dnsutil.Fqdn(name), Class: class},
		RFC3597: rdata.RFC3597{RRType: rrType},
	}
}

func TestParseValidOperations(t *testing.T) {
	deleteRecord := testRR(t, "host.example.com. 0 IN A 192.0.2.1")
	deleteRecord.Header().Class = dns.ClassNONE
	m := testMessage(t,
		testRR(t, "host.example.com. 300 IN A 192.0.2.1"),
		deleteRecord,
		emptyRR("host.example.com.", dns.ClassANY, dns.TypeA),
		emptyRR("host.example.com.", dns.ClassANY, dns.TypeANY),
	)

	got, err := Parse(m)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []OpKind{OpAdd, OpDeleteRecord, OpDeleteRRSet, OpDeleteName}
	if len(got.Ops) != len(want) {
		t.Fatalf("operations = %d, want %d", len(got.Ops), len(want))
	}
	for i, kind := range want {
		if got.Ops[i].Kind != kind {
			t.Errorf("operation %d = %s, want %s", i, got.Ops[i].Kind, kind)
		}
	}
}

func TestParseRejectsPrerequisites(t *testing.T) {
	m := testMessage(t, testRR(t, "host.example.com. 300 IN A 192.0.2.1"))
	m.Answer = []dns.RR{testRR(t, "host.example.com. 0 IN A 192.0.2.1")}
	_, err := Parse(m)
	if err == nil || Rcode(err) != dns.RcodeNotImplemented {
		t.Fatalf("Parse error = %v, rcode=%s; want NOTIMPL", err, dns.RcodeToString[Rcode(err)])
	}
}

func TestParseRejectsOutOfZone(t *testing.T) {
	_, err := Parse(testMessage(t, testRR(t, "host.other.example. 300 IN A 192.0.2.1")))
	if err == nil || Rcode(err) != dns.RcodeNotZone {
		t.Fatalf("Parse error = %v, rcode=%s; want NOTZONE", err, dns.RcodeToString[Rcode(err)])
	}
}

func TestParseRejectsMalformedDeleteForms(t *testing.T) {
	cases := map[string]dns.RR{
		"delete record without rdata": emptyRR("host.example.com.", dns.ClassNONE, dns.TypeA),
		"delete rrset with rdata": func() dns.RR {
			rr := testRR(t, "host.example.com. 0 IN A 192.0.2.1")
			rr.Header().Class = dns.ClassANY
			return rr
		}(),
		"delete with ttl": func() dns.RR {
			rr := emptyRR("host.example.com.", dns.ClassANY, dns.TypeA)
			rr.Header().TTL = 30
			return rr
		}(),
	}
	for name, rr := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(testMessage(t, rr))
			if err == nil || Rcode(err) != dns.RcodeFormatError {
				t.Fatalf("Parse error = %v; want FORMERR", err)
			}
		})
	}
}

func TestParseOperationLimit(t *testing.T) {
	m := dns.NewMsg("example.com.", dns.TypeSOA)
	m.Opcode = dns.OpcodeUpdate
	for range MaxOperations + 1 {
		m.Ns = append(m.Ns, testRR(t, "host.example.com. 300 IN A 192.0.2.1"))
	}
	_, err := Parse(m)
	if err == nil || Rcode(err) != dns.RcodeRefused {
		t.Fatalf("Parse error = %v, rcode=%s; want REFUSED", err, dns.RcodeToString[Rcode(err)])
	}
}

func FuzzParse(f *testing.F) {
	m := dns.NewMsg("example.com.", dns.TypeSOA)
	m.Opcode = dns.OpcodeUpdate
	rr, err := dns.New("host.example.com. 300 IN A 192.0.2.1")
	if err != nil {
		f.Fatal(err)
	}
	m.Ns = append(m.Ns, rr)
	if err := m.Pack(); err != nil {
		f.Fatal(err)
	}
	f.Add(append([]byte(nil), m.Data...))
	f.Fuzz(func(t *testing.T, data []byte) {
		msg := &dns.Msg{Data: data}
		if err := msg.Unpack(); err != nil {
			return
		}
		_, _ = Parse(msg)
	})
}

func TestRcodeDefaultsToFormErr(t *testing.T) {
	if got := Rcode(errors.New("plain")); got != dns.RcodeFormatError {
		t.Fatalf("Rcode = %s, want FORMERR", dns.RcodeToString[got])
	}
}
