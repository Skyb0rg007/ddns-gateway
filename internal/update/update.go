// Package update parses RFC 2136 DNS UPDATE messages into a typed Go representation.
package update

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ErrNotUpdate is returned when the message opcode is not UPDATE.
var ErrNotUpdate = errors.New("message is not a DNS UPDATE")

// ErrBadZone is returned when the zone section is malformed.
var ErrBadZone = errors.New("zone section must contain exactly one SOA-typed RR")

// MaxOperations bounds the work and upstream mutations caused by one request.
const MaxOperations = 100

// Error is a parse or validation error with the DNS RCODE that should be
// returned to the client.
type Error struct {
	Rcode uint16
	Err   error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func validationError(rcode uint16, format string, args ...any) error {
	return &Error{Rcode: rcode, Err: fmt.Errorf(format, args...)}
}

// Rcode returns the appropriate response code for a parsing error.
func Rcode(err error) uint16 {
	var updateErr *Error
	if errors.As(err, &updateErr) {
		return updateErr.Rcode
	}
	return dns.RcodeFormatError
}

// OpKind classifies an operation in the Update section (RFC 2136 §3.4.2).
type OpKind int

const (
	// OpAdd adds the RR to its RRset (CLASS == ZCLASS).
	OpAdd OpKind = iota
	// OpDeleteRecord deletes a specific RR from an RRset (CLASS == NONE).
	OpDeleteRecord
	// OpDeleteRRSet deletes an entire RRset by name+type (CLASS == ANY, TYPE != ANY).
	OpDeleteRRSet
	// OpDeleteName deletes all RRsets for a name (CLASS == ANY, TYPE == ANY).
	OpDeleteName
)

func (k OpKind) String() string {
	switch k {
	case OpAdd:
		return "Add"
	case OpDeleteRecord:
		return "DeleteRecord"
	case OpDeleteRRSet:
		return "DeleteRRSet"
	case OpDeleteName:
		return "DeleteName"
	default:
		return fmt.Sprintf("OpKind(%d)", int(k))
	}
}

// Op is a single operation in an UPDATE request.
type Op struct {
	Kind OpKind
	RR   dns.RR // the resource record; for OpDeleteName only the name matters
}

func (o Op) String() string {
	name := o.RR.Header().Name
	switch o.Kind {
	case OpAdd:
		return fmt.Sprintf("  Add       %s", o.RR)
	case OpDeleteRecord:
		return fmt.Sprintf("  DeleteRecord  %s", o.RR)
	case OpDeleteRRSet:
		return fmt.Sprintf("  DeleteRRSet  %s %s", name, dns.TypeToString[dns.RRToType(o.RR)])
	case OpDeleteName:
		return fmt.Sprintf("  DeleteName   %s", name)
	default:
		return fmt.Sprintf("  %s %s", o.Kind, o.RR)
	}
}

// Update is the parsed representation of an RFC 2136 UPDATE message.
type Update struct {
	Zone    string   // zone name (from Question[0])
	Prereqs []dns.RR // prerequisite RRs (from Answer section), uninterpreted
	Ops     []Op     // classified update operations (from Authority section)
}

func (u *Update) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "UPDATE zone=%s\n", u.Zone)
	if len(u.Prereqs) > 0 {
		fmt.Fprintf(&b, "Prerequisites (%d):\n", len(u.Prereqs))
		for _, rr := range u.Prereqs {
			fmt.Fprintf(&b, "  %s\n", rr)
		}
	}
	fmt.Fprintf(&b, "Operations (%d):\n", len(u.Ops))
	for _, op := range u.Ops {
		fmt.Fprintf(&b, "%s\n", op)
	}
	return b.String()
}

// Parse classifies the Update section of an RFC 2136 UPDATE message.
// r must be fully unpacked before calling (call r.Unpack() first).
func Parse(r *dns.Msg) (*Update, error) {
	if r.Opcode != dns.OpcodeUpdate {
		return nil, ErrNotUpdate
	}
	if len(r.Question) != 1 || dns.RRToType(r.Question[0]) != dns.TypeSOA {
		return nil, ErrBadZone
	}

	zclass := r.Question[0].Header().Class
	zone := dnsutil.Canonical(r.Question[0].Header().Name)
	if zclass != dns.ClassINET {
		return nil, validationError(dns.RcodeFormatError, "zone class must be IN")
	}
	if !validName(zone) {
		return nil, validationError(dns.RcodeFormatError, "invalid zone name %q", zone)
	}
	if len(r.Ns) > MaxOperations {
		return nil, validationError(dns.RcodeRefused, "too many update operations: %d (maximum %d)", len(r.Ns), MaxOperations)
	}

	rdlengths, err := updateRDLENGTHs(r)
	if err != nil {
		return nil, validationError(dns.RcodeFormatError, "inspect update wire data: %v", err)
	}

	u := &Update{
		Zone:    zone,
		Prereqs: r.Answer,
	}

	for _, rr := range r.Answer {
		if !inZone(rr.Header().Name, zone) {
			return nil, validationError(dns.RcodeNotZone, "prerequisite name %q is outside zone %q", rr.Header().Name, zone)
		}
	}
	if len(r.Answer) > 0 {
		return nil, validationError(dns.RcodeNotImplemented, "prerequisites are not supported")
	}

	for i, rr := range r.Ns {
		hdr := rr.Header()
		rrType := dns.RRToType(rr)
		if !validName(hdr.Name) {
			return nil, validationError(dns.RcodeFormatError, "invalid update name %q", hdr.Name)
		}
		if !inZone(hdr.Name, zone) {
			return nil, validationError(dns.RcodeNotZone, "update name %q is outside zone %q", hdr.Name, zone)
		}

		var kind OpKind
		switch {
		case hdr.Class == dns.ClassANY && rrType == dns.TypeANY:
			kind = OpDeleteName
		case hdr.Class == dns.ClassANY:
			kind = OpDeleteRRSet
		case hdr.Class == dns.ClassNONE:
			kind = OpDeleteRecord
		case hdr.Class == zclass:
			kind = OpAdd
		default:
			return nil, fmt.Errorf("unrecognized update RR class %d", hdr.Class)
		}
		if err := validateOperation(kind, rrType, hdr.TTL, rdlengthAt(rdlengths, i)); err != nil {
			return nil, err
		}

		u.Ops = append(u.Ops, Op{Kind: kind, RR: rr})
	}

	return u, nil
}

func validateOperation(kind OpKind, rrType uint16, ttl uint32, rdlength *uint16) error {
	if rrType >= dns.TypeIXFR && kind != OpDeleteName {
		return validationError(dns.RcodeFormatError, "metatype %s is not valid in an update operation", dns.TypeToString[rrType])
	}
	switch kind {
	case OpAdd:
		if rrType == dns.TypeANY {
			return validationError(dns.RcodeFormatError, "ANY cannot be added")
		}
	case OpDeleteRecord:
		if ttl != 0 {
			return validationError(dns.RcodeFormatError, "delete-record TTL must be zero")
		}
		if rdlength != nil && *rdlength == 0 {
			return validationError(dns.RcodeFormatError, "delete-record must contain RDATA")
		}
	case OpDeleteRRSet, OpDeleteName:
		if ttl != 0 {
			return validationError(dns.RcodeFormatError, "delete TTL must be zero")
		}
		if rdlength != nil && *rdlength != 0 {
			return validationError(dns.RcodeFormatError, "RRset/name deletion must not contain RDATA")
		}
	}
	return nil
}

func validName(name string) bool {
	_, err := dns.New(dnsutil.Fqdn(name) + " 0 IN A 192.0.2.1")
	return err == nil
}

func inZone(name, zone string) bool {
	name = dnsutil.Canonical(name)
	zone = dnsutil.Canonical(zone)
	return name == zone || strings.HasSuffix(name, "."+zone)
}

func rdlengthAt(lengths []uint16, i int) *uint16 {
	if i >= len(lengths) {
		return nil
	}
	return &lengths[i]
}

// updateRDLENGTHs reads the Authority-section RDLENGTH values from the
// original wire message. The decoded RR structs do not retain this field,
// which is needed to distinguish an empty delete-RRset from zero-valued RDATA.
func updateRDLENGTHs(r *dns.Msg) ([]uint16, error) {
	if len(r.Data) == 0 {
		return nil, nil
	}
	data := r.Data
	if len(data) < 12 {
		return nil, errors.New("short DNS header")
	}
	qd := int(binary.BigEndian.Uint16(data[4:6]))
	an := int(binary.BigEndian.Uint16(data[6:8]))
	ns := int(binary.BigEndian.Uint16(data[8:10]))
	off := 12
	var err error
	for range qd {
		off, err = skipWireName(data, off)
		if err != nil {
			return nil, err
		}
		if off+4 > len(data) {
			return nil, errors.New("short question")
		}
		off += 4
	}
	for range an {
		off, _, err = skipWireRR(data, off)
		if err != nil {
			return nil, err
		}
	}
	lengths := make([]uint16, 0, ns)
	for range ns {
		var rdlength uint16
		off, rdlength, err = skipWireRR(data, off)
		if err != nil {
			return nil, err
		}
		lengths = append(lengths, rdlength)
	}
	return lengths, nil
}

func skipWireRR(data []byte, off int) (int, uint16, error) {
	off, err := skipWireName(data, off)
	if err != nil {
		return 0, 0, err
	}
	if off+10 > len(data) {
		return 0, 0, errors.New("short resource-record header")
	}
	rdlength := binary.BigEndian.Uint16(data[off+8 : off+10])
	off += 10
	if off+int(rdlength) > len(data) {
		return 0, 0, errors.New("short resource-record data")
	}
	return off + int(rdlength), rdlength, nil
}

func skipWireName(data []byte, off int) (int, error) {
	for {
		if off >= len(data) {
			return 0, errors.New("short domain name")
		}
		n := int(data[off])
		off++
		switch {
		case n == 0:
			return off, nil
		case n&0xc0 == 0xc0:
			if off >= len(data) {
				return 0, errors.New("short compressed name")
			}
			return off + 1, nil
		case n&0xc0 != 0:
			return 0, errors.New("invalid label length")
		case n > 63 || off+n > len(data):
			return 0, errors.New("invalid domain label")
		default:
			off += n
		}
	}
}
