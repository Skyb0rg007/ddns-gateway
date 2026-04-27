package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	// "context"
	"flag"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

func main() {
	var hostname string
	var intname string
	var zone string
	var key string

	flag.StringVar(&hostname, "hostname", "", "the hostname")
	flag.StringVar(&zone, "zone", "", "the zone")
	flag.StringVar(&intname, "interface", "", "network interface")
	flag.StringVar(&key, "key", "", "TSIG key")
	flag.Parse()

	if hostname == "" {
		hn, err := os.Hostname()
		if err != nil {
			fmt.Println("Unable to get hostname", err)
			os.Exit(1)
		}
		hostname = hn
	}
	if zone == "" {
		fmt.Println("Zone not provided")
		os.Exit(1)
	}
	if intname == "" {
		fmt.Println("Interface not provided")
		os.Exit(1)
	}
	secret, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		panic("Invalid key" + err.Error())
	}

	intf, err := net.InterfaceByName(intname)
	if err != nil {
		fmt.Println("Unable to get interface", err)
		os.Exit(1)
	}
	addrs, err := intf.Addrs()
	if err != nil {
		fmt.Println("Unable to get interface addresses", err)
		os.Exit(1)
	}
	netipAddrs := make([]netip.Addr, 0)
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			panic("net.Interface.Addrs() not a net.IPNet")
		}
		a, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			panic("Invalid net.IPNet")
		}
		netipAddrs = append(netipAddrs, a.Unmap())
	}

	name := hostname + "." + zone + "."

	msg := dns.NewMsg(zone, dns.TypeSOA)
	msg.Opcode = dns.OpcodeUpdate

	// Header
	// Zone            (Question,  msg.Question)
	// Prerequisite    (Answer,    msg.Answer)
	// Update 		   (Authority, msg.Ns)
	// Additional Data (msg.Extra)

	// Pseudo-header section
	msg.Pseudo = append(msg.Pseudo, dns.NewTSIG(name, dns.HmacSHA256, 0))

	// Zone Section
	// msg.Question = append(msg.Question, ...)
	// pre-populated with SOA record in NewMsg()

	// Prerequisite Section
	// msg.Answer = append(msg.Answer, ...)

	// Update Section
	// (1) Add RRs to an RRset
	//   Just add the new RR to the set
	// (2) Delete an RRset
	//   Configure the NAME and TYPE to delete
	//   Set the TTL to 0 and CLASS to ANY, no RDATA
	// (3) Delete all RRsets from a name
	//   Same as above but with TYPE as ANY
	// (4) Delete an RR from an RRset
	//   Configure the NAME, TYPE, and RDATA
	//   Set the TTL to 0 and CLASS to NONE

	msg.Ns = append(msg.Ns,
		&dns.ANY{
			Hdr: dns.Header{
				Name:  name,
				Class: dns.ClassANY,
			},
		},
		&dns.AAAA{
			Hdr: dns.Header{
				Name:  name,
				Class: dns.ClassINET,
				TTL:   3600,
			},
			AAAA: rdata.AAAA{
				Addr: netip.MustParseAddr("fd42::1"),
			},
		})

	for _, addr := range netipAddrs {
		var rr dns.RR
		if addr.Is4() {
			rr = &dns.A{
				Hdr: dns.Header{
					Name:  name,
					Class: dns.ClassINET,
					TTL:   3600,
				},
				A: rdata.A{
					Addr: addr,
				},
			}
		} else if addr.Is6() {
			rr = &dns.AAAA{
				Hdr: dns.Header{
					Name:  name,
					Class: dns.ClassINET,
					TTL:   3600,
				},
				AAAA: rdata.AAAA{
					Addr: addr,
				},
			}
		} else {
			panic("addr is not IPv4 or IPv6")
		}
		msg.Ns = append(msg.Ns, rr)
	}

	if len(secret) != 0 {
		signer := dns.HmacTSIG{
			Secret: secret,
		}
		opts := &dns.TSIGOption{}
		if err := dns.TSIGSign(msg, signer, opts); err != nil {
			panic(err)
		}
	}

	fmt.Println(msg)

	// msg = dns.NewMsg("google.com", dns.TypeAAAA)
	//
	// client := dns.NewClient()
	// ctx := context.TODO()
	// resp, rtt, err := client.Exchange(ctx, msg, "udp", "127.0.0.53:53")
	// if err != nil {
	// 	fmt.Println("Err:", err)
	// }
	// fmt.Println("Resp:", resp)
	// fmt.Println("Rtt:", rtt)
}
