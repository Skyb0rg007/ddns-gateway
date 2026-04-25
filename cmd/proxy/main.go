package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"

	"codeberg.org/miekg/dns"

	"github.com/Skyb0rg/authoritative-dns-proxy/internal/config"
	"github.com/Skyb0rg/authoritative-dns-proxy/internal/update"
)

type updateHandler struct {
	// keys maps TSIG key name (e.g. "mykey.") to its signer.
	keys map[string]dns.HmacTSIG
	cfg  *config.Config
}

func (h *updateHandler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	if err := r.Unpack(); err != nil {
		log.Printf("unpack error from %s: %v", w.RemoteAddr(), err)
		sendRcode(w, r, dns.RcodeFormatError, tsigResponseState{})
		return
	}

	if r.Opcode != dns.OpcodeUpdate {
		sendRcode(w, r, dns.RcodeRefused, tsigResponseState{})
		return
	}

	// Authenticate via TSIG if the request carries one.
	tsig := findTSIG(r)
	var tsigState tsigResponseState
	if tsig != nil {
		keyName := tsig.Header().Name
		signer, ok := h.keys[keyName]
		if !ok {
			log.Printf("unknown TSIG key %q from %s", keyName, w.RemoteAddr())
			sendRcode(w, r, dns.RcodeBadKey, tsigResponseState{})
			return
		}
		opts := &dns.TSIGOption{}
		if err := dns.TSIGVerify(r, signer, opts); err != nil {
			log.Printf("TSIG verify failed from %s: %v", w.RemoteAddr(), err)
			sendRcode(w, r, dns.RcodeBadSig, tsigResponseState{})
			return
		}
		tsigState = tsigResponseState{
			keyName:    keyName,
			algorithm:  tsig.Algorithm,
			signer:     signer,
			requestMAC: opts.RequestMAC,
		}
	}

	upd, err := update.Parse(r)
	if err != nil {
		log.Printf("parse error from %s: %v", w.RemoteAddr(), err)
		sendRcode(w, r, dns.RcodeFormatError, tsigState)
		return
	}

	// Check per-TSIG authorization for each operation.
	if tsig != nil {
		keyName := tsig.Header().Name
		for _, op := range upd.Ops {
			rrType := dns.RRToType(op.RR)
			rrName := op.RR.Header().Name
			if !h.cfg.Authorized(keyName, rrName, rrType, opAction(op.Kind)) {
				log.Printf("authorization denied: key=%q name=%q type=%s action=%s from %s",
					keyName, rrName, dns.TypeToString[rrType], opAction(op.Kind), w.RemoteAddr())
				sendRcode(w, r, dns.RcodeRefused, tsigState)
				return
			}
		}
	}

	fmt.Printf("--- UPDATE from %s ---\n%s", w.RemoteAddr(), upd)

	resp := new(dns.Msg)
	resp.ID = r.ID
	resp.Opcode = dns.OpcodeUpdate
	resp.Response = true
	resp.Rcode = dns.RcodeSuccess
	if err := signAndWrite(w, resp, tsigState); err != nil {
		log.Printf("write response error: %v", err)
	}
}

// tsigResponseState carries the information needed to TSIG-sign a response.
// The zero value means no TSIG signing.
type tsigResponseState struct {
	keyName    string
	algorithm  string
	signer     dns.HmacTSIG
	requestMAC string
}


func signAndWrite(w dns.ResponseWriter, resp *dns.Msg, ts tsigResponseState) error {
	if ts.keyName != "" {
		resp.Pseudo = append(resp.Pseudo, dns.NewTSIG(ts.keyName, ts.algorithm, 300))
		opts := &dns.TSIGOption{RequestMAC: ts.requestMAC}
		if err := dns.TSIGSign(resp, ts.signer, opts); err != nil {
			return fmt.Errorf("TSIGSign: %w", err)
		}
	}
	_, err := resp.WriteTo(w)
	return err
}

func sendRcode(w dns.ResponseWriter, r *dns.Msg, rcode uint16, ts tsigResponseState) {
	resp := new(dns.Msg)
	resp.ID = r.ID
	resp.Opcode = r.Opcode
	resp.Response = true
	resp.Rcode = rcode
	if err := signAndWrite(w, resp, ts); err != nil {
		log.Printf("write error response: %v", err)
	}
}

// findTSIG returns the first TSIG record in the pseudo section, or nil.
func findTSIG(r *dns.Msg) *dns.TSIG {
	for _, rr := range r.Pseudo {
		if t, ok := rr.(*dns.TSIG); ok {
			return t
		}
	}
	return nil
}

// opAction maps an update.OpKind to its config.Action string.
func opAction(k update.OpKind) config.Action {
	switch k {
	case update.OpAdd:
		return config.ActionAdd
	case update.OpDeleteRecord:
		return config.ActionDeleteRecord
	case update.OpDeleteRRSet:
		return config.ActionDeleteRRSet
	case update.OpDeleteName:
		return config.ActionDeleteName
	default:
		return config.Action(k.String())
	}
}

// acceptUpdate is a MsgAcceptFunc that permits UPDATE messages in addition to
// the standard query types that DefaultMsgAcceptFunc accepts.
func acceptUpdate(m *dns.Msg) dns.MsgAcceptAction {
	if m.Opcode == dns.OpcodeUpdate {
		return dns.MsgAccept
	}
	return dns.DefaultMsgAcceptFunc(m)
}

func main() {
	var addr string
	var zones []string
	var configPath string

	flag.StringVar(&addr, "addr", ":53", "listen address")
	flag.StringVar(&configPath, "config", "", "path to JSON config file")
	flag.Func("zone", "zone to serve (repeatable)", func(z string) error {
		zones = append(zones, z)
		return nil
	})
	flag.Parse()

	if configPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		os.Exit(1)
	}
	if len(zones) == 0 {
		fmt.Fprintln(os.Stderr, "at least one -zone is required")
		os.Exit(1)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}
	keys, err := cfg.TSIGKeys()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	handler := &updateHandler{keys: keys, cfg: cfg}
	mux := dns.NewServeMux()
	for _, z := range zones {
		mux.Handle(z, handler)
	}

	udpSrv := dns.NewServer()
	udpSrv.Addr = addr
	udpSrv.Net = "udp"
	udpSrv.Handler = mux
	udpSrv.MsgAcceptFunc = acceptUpdate

	tcpSrv := dns.NewServer()
	tcpSrv.Addr = addr
	tcpSrv.Net = "tcp"
	tcpSrv.Handler = mux
	tcpSrv.MsgAcceptFunc = acceptUpdate

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("listening on %s (UDP)", addr)
		if err := udpSrv.ListenAndServe(); err != nil {
			log.Printf("UDP server error: %v", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("listening on %s (TCP)", addr)
		if err := tcpSrv.ListenAndServe(); err != nil {
			log.Printf("TCP server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down")
	udpSrv.Shutdown(context.Background())
	tcpSrv.Shutdown(context.Background())
	wg.Wait()
}
