// Package update parses RFC 2136 DNS UPDATE messages into a typed Go representation.
package update

import (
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

// Update is the parsed representation of an RFC 2136 UPDATE message.
type Update struct {
	Zone    string   // zone name (from Question[0])
	Prereqs []dns.RR // prerequisite RRs (from Answer section), uninterpreted
	Ops     []Op     // classified update operations (from Authority section)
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

	for _, rr := range r.Ns {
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
		if err := validateOperation(kind, rrType, hdr.TTL); err != nil {
			return nil, err
		}

		u.Ops = append(u.Ops, Op{Kind: kind, RR: rr})
	}

	return u, nil
}

func validateOperation(kind OpKind, rrType uint16, ttl uint32) error {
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
	case OpDeleteRRSet, OpDeleteName:
		if ttl != 0 {
			return validationError(dns.RcodeFormatError, "delete TTL must be zero")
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
