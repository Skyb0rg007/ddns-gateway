// Package update parses RFC 2136 DNS UPDATE messages into a typed Go representation.
package update

import (
	"errors"
	"fmt"
	"strings"

	"codeberg.org/miekg/dns"
)

// ErrNotUpdate is returned when the message opcode is not UPDATE.
var ErrNotUpdate = errors.New("message is not a DNS UPDATE")

// ErrBadZone is returned when the zone section is malformed.
var ErrBadZone = errors.New("zone section must contain exactly one SOA-typed RR")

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
	zone := r.Question[0].Header().Name

	u := &Update{
		Zone:    zone,
		Prereqs: r.Answer,
	}

	for _, rr := range r.Ns {
		hdr := rr.Header()
		rrType := dns.RRToType(rr)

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

		u.Ops = append(u.Ops, Op{Kind: kind, RR: rr})
	}

	return u, nil
}
