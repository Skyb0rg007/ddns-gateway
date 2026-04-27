package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"

	"codeberg.org/miekg/dns"
	"golang.org/x/sys/unix"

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

func activationFiles() []*os.File {
	defer func() {
		os.Unsetenv("LISTEN_PID")
		os.Unsetenv("LISTEN_FDS")
		os.Unsetenv("LISTEN_FDNAMES")
	}()

	pid, err := strconv.Atoi(os.Getenv("LISTEN_PID"))
	if err != nil || pid != os.Getpid() {
		return nil
	}

	nfds, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || nfds <= 0 {
		return nil
	}

	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	files := make([]*os.File, 0, nfds)
	for i := range nfds {
		fd := 3 + i
		unix.CloseOnExec(fd)
		name := "LISTEN_FD_" + strconv.Itoa(fd)
		if i < len(names) && len(names[i]) > 0 {
			name = names[i]
		}
		files = append(files, os.NewFile(uintptr(fd), name))
	}

	return files
}

func main() {
	var addr string
	var zones []string
	var configPath string

	flag.StringVar(&addr, "addr", "", "listen address (not required with systemd socket activation)")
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
	udpSrv.Handler = mux
	udpSrv.MsgAcceptFunc = acceptUpdate

	tcpSrv := dns.NewServer()
	tcpSrv.Handler = mux
	tcpSrv.MsgAcceptFunc = acceptUpdate

	// Use systemd socket activation if descriptors are available; otherwise
	// fall back to binding the address given by -addr.
	if files := activationFiles(); len(files) > 0 {
		for _, f := range files {
			sockType, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
			if err != nil {
				fmt.Fprintf(os.Stderr, "getsockopt on activation fd %s: %v\n", f.Name(), err)
				os.Exit(1)
			}
			switch sockType {
			case unix.SOCK_DGRAM:
				pc, err := net.FilePacketConn(f)
				f.Close()
				if err != nil {
					fmt.Fprintf(os.Stderr, "FilePacketConn on activation fd %s: %v\n", f.Name(), err)
					os.Exit(1)
				}
				udpSrv.PacketConn = pc
			case unix.SOCK_STREAM:
				ln, err := net.FileListener(f)
				f.Close()
				if err != nil {
					fmt.Fprintf(os.Stderr, "FileListener on activation fd %s: %v\n", f.Name(), err)
					os.Exit(1)
				}
				tcpSrv.Listener = ln
			default:
				fmt.Fprintf(os.Stderr, "unexpected socket type %d for activation fd %s\n", sockType, f.Name())
				os.Exit(1)
			}
		}
		log.Printf("using systemd socket activation (%d fd(s))", len(files))
	} else {
		if addr == "" {
			fmt.Fprintln(os.Stderr, "-addr is required without systemd socket activation")
			os.Exit(1)
		}
		udpSrv.Addr = addr
		udpSrv.Net = "udp"
		tcpSrv.Addr = addr
		tcpSrv.Net = "tcp"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		if udpSrv.PacketConn != nil {
			log.Printf("listening on %s (UDP)", udpSrv.PacketConn.LocalAddr())
		} else {
			log.Printf("listening on %s (UDP)", addr)
		}
		if err := udpSrv.ListenAndServe(); err != nil {
			log.Printf("UDP server error: %v", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if tcpSrv.Listener != nil {
			log.Printf("listening on %s (TCP)", tcpSrv.Listener.Addr())
		} else {
			log.Printf("listening on %s (TCP)", addr)
		}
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
