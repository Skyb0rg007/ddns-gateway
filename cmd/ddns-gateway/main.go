package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"golang.org/x/sys/unix"

	"github.com/Skyb0rg007/ddns-gateway/internal/config"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/logging"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/porkbun"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/rfc2136"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// newProvider constructs the upstream DNS backend that authorized UPDATE
// operations are proxied to.
//
//	log      logs each operation and makes no real changes (default)
//	porkbun  Porkbun HTTP API; reads PORKBUN_API_KEY and PORKBUN_SECRET_API_KEY
//	rfc2136  forwards to another RFC 2136 server; reads DNSUPDATE_* (see the
//	         rfc2136 package docs)
func newProvider(name string) (dnsapi.Provider, error) {
	switch name {
	case "log":
		return logging.NewDefault(), nil
	case "porkbun":
		apiKey := os.Getenv("PORKBUN_API_KEY")
		secretKey := os.Getenv("PORKBUN_SECRET_API_KEY")
		if apiKey == "" || secretKey == "" {
			return nil, fmt.Errorf("porkbun: PORKBUN_API_KEY and PORKBUN_SECRET_API_KEY must be set")
		}
		return porkbun.New(apiKey, secretKey), nil
	case "rfc2136":
		return rfc2136.NewFromEnv()
	default:
		return nil, fmt.Errorf("unknown provider %q (available: log, porkbun, rfc2136)", name)
	}
}

type updateHandler struct {
	// keys maps TSIG key name (e.g. "mykey.") to its signer.
	keys     map[string]dns.HmacTSIG
	cfg      *config.Config
	provider dnsapi.Provider
}

func (h *updateHandler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	// logLine is set at every return path and emitted once via defer.
	var logLine string
	defer func() { log.Printf("from=%s %s", w.RemoteAddr(), logLine) }()

	if err := r.Unpack(); err != nil {
		logLine = fmt.Sprintf("status=invalid reason=%q", "unpack: "+err.Error())
		sendRcode(w, r, dns.RcodeFormatError, tsigResponseState{})
		return
	}

	if r.Opcode != dns.OpcodeUpdate {
		logLine = fmt.Sprintf("status=invalid reason=%q", dns.OpcodeToString[r.Opcode]+" is not UPDATE")
		sendRcode(w, r, dns.RcodeRefused, tsigResponseState{})
		return
	}

	// Authenticate via TSIG if the request carries one.
	tsig := findTSIG(r)
	var tsigState tsigResponseState
	var keyName string
	if tsig != nil {
		keyName = tsig.Header().Name
		signer, ok := h.keys[keyName]
		if !ok {
			logLine = fmt.Sprintf("status=unauthenticated key=%q reason=%q", keyName, "unknown TSIG key")
			sendTSIGError(w, r, tsig, dns.RcodeBadKey)
			return
		}
		opts := &dns.TSIGOption{}
		if err := dns.TSIGVerify(r, signer, opts); err != nil {
			logLine = fmt.Sprintf("status=unauthenticated key=%q reason=%q", keyName, "TSIG verify: "+err.Error())
			switch {
			case errors.Is(err, dns.ErrTime):
				// BADTIME: the key is valid, so the response is signed and
				// carries the server's time for the client to correct and retry.
				sendBadTime(w, r, tsig, signer)
			case errors.Is(err, dns.ErrKey):
				sendTSIGError(w, r, tsig, dns.RcodeBadKey)
			default:
				sendTSIGError(w, r, tsig, dns.RcodeBadSig)
			}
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
		logLine = fmt.Sprintf("status=invalid reason=%q", "parse: "+err.Error())
		sendRcode(w, r, dns.RcodeFormatError, tsigState)
		return
	}

	// Check per-TSIG authorization for each operation.
	if tsig != nil {
		for _, op := range upd.Ops {
			rrType := dns.RRToType(op.RR)
			rrName := op.RR.Header().Name
			if !h.cfg.Authorized(keyName, rrName, rrType, opAction(op.Kind)) {
				logLine = fmt.Sprintf("status=unauthorized key=%q name=%q type=%s action=%s",
					keyName, rrName, dns.TypeToString[rrType], opAction(op.Kind))
				sendRcode(w, r, dns.RcodeRefused, tsigState)
				return
			}
		}
	}

	if err := applyUpdate(ctx, h.provider, upd); err != nil {
		logLine = fmt.Sprintf("status=error key=%q reason=%q", keyName, err.Error())
		sendRcode(w, r, dns.RcodeServerFailure, tsigState)
		return
	}

	if keyName != "" {
		logLine = fmt.Sprintf("status=ok key=%q ops=%d", keyName, len(upd.Ops))
	} else {
		logLine = fmt.Sprintf("status=ok ops=%d", len(upd.Ops))
	}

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

// sendTSIGError sends an unsigned response carrying a TSIG record whose Error
// field is set to tsigError (RFC 8945 §5.3.2). It is used when the request's
// TSIG cannot be validated — an unknown key (BADKEY) or a bad MAC (BADSIG) — so
// no trusted MAC can be produced and the TSIG MAC is left empty. The message
// RCODE is NOTAUTH; tsigError carries the specific TSIG failure.
func sendTSIGError(w dns.ResponseWriter, r *dns.Msg, reqTSIG *dns.TSIG, tsigError uint16) {
	resp := new(dns.Msg)
	resp.ID = r.ID
	resp.Opcode = r.Opcode
	resp.Response = true
	resp.Rcode = dns.RcodeNotAuth

	t := dns.NewTSIG(reqTSIG.Header().Name, reqTSIG.Algorithm, reqTSIG.Fudge, int64(reqTSIG.TimeSigned))
	t.OrigID = r.ID
	t.Error = tsigError
	resp.Pseudo = append(resp.Pseudo, t)

	if _, err := resp.WriteTo(w); err != nil {
		log.Printf("write TSIG error response: %v", err)
	}
}

// sendBadTime sends a signed BADTIME response (RFC 8945 §5.3.3). Because the key
// is valid, the response is signed; its TSIG OtherData carries the server's
// current time (a 48-bit value) so the client can correct its clock and retry.
func sendBadTime(w dns.ResponseWriter, r *dns.Msg, reqTSIG *dns.TSIG, signer dns.HmacTSIG) {
	resp := new(dns.Msg)
	resp.ID = r.ID
	resp.Opcode = r.Opcode
	resp.Response = true
	resp.Rcode = dns.RcodeNotAuth

	now := uint64(time.Now().Unix())
	t := dns.NewTSIG(reqTSIG.Header().Name, reqTSIG.Algorithm, reqTSIG.Fudge)
	t.Error = dns.RcodeBadTime
	t.OtherLen = 6
	t.OtherData = hex.EncodeToString([]byte{
		byte(now >> 40), byte(now >> 32), byte(now >> 24),
		byte(now >> 16), byte(now >> 8), byte(now),
	})
	resp.Pseudo = append(resp.Pseudo, t)

	// The request MAC is prepended to the digest of a signed response.
	opts := &dns.TSIGOption{RequestMAC: reqTSIG.MAC}
	if err := dns.TSIGSign(resp, signer, opts); err != nil {
		log.Printf("sign BADTIME response: %v", err)
		return
	}
	if _, err := resp.WriteTo(w); err != nil {
		log.Printf("write BADTIME response: %v", err)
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
		return config.ActionDelete
	case update.OpDeleteRRSet:
		return config.ActionDelete
	case update.OpDeleteName:
		return config.ActionDelete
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

func sdNotify(state string) error {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return nil
	}

	socketAddr := &net.UnixAddr{
		Name: name,
		Net:  "unixgram",
	}
	conn, err := net.DialUnix(socketAddr.Net, nil, socketAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte(state)); err != nil {
		return err
	}

	return nil
}

func activationFiles() []*os.File {
	// Always unset the environment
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

// applyUpdate dispatches each operation in upd to the provider in order,
// returning on the first error.
func applyUpdate(ctx context.Context, p dnsapi.Provider, upd *update.Update) error {
	for _, op := range upd.Ops {
		hdr := op.RR.Header()
		name := hdr.Name
		typeName := dns.TypeToString[dns.RRToType(op.RR)]

		var err error
		switch op.Kind {
		case update.OpAdd:
			err = p.AddRecord(ctx, upd.Zone, dnsapi.Record{
				Name:    name,
				Type:    typeName,
				Content: rrContent(op.RR),
				TTL:     strconv.FormatUint(uint64(hdr.TTL), 10),
			})
		case update.OpDeleteRecord:
			err = p.DeleteRecord(ctx, upd.Zone, dnsapi.Record{
				Name:    name,
				Type:    typeName,
				Content: rrContent(op.RR),
			})
		case update.OpDeleteRRSet:
			err = p.DeleteRRSet(ctx, upd.Zone, name, typeName)
		case update.OpDeleteName:
			err = p.DeleteName(ctx, upd.Zone, name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// rrContent extracts the RDATA portion of a dns.RR's zone-file string
// representation (everything after "name TTL CLASS TYPE").
func rrContent(rr dns.RR) string {
	// dns.RR.String() returns tab-separated fields:
	// name \t TTL \t CLASS \t TYPE \t <rdata...>
	s := rr.String()
	for i := 0; i < 4; i++ {
		if j := strings.IndexByte(s, '\t'); j >= 0 {
			s = s[j+1:]
		}
	}
	return s
}

func newServer(mux *dns.ServeMux) *dns.Server {
	srv := dns.NewServer()
	srv.Handler = mux
	srv.MsgAcceptFunc = acceptUpdate
	return srv
}

func main() {
	var addrs []string
	var configPath string
	var providerName string

	flag.Func("addr", "listen address for both UDP and TCP (repeatable; not required with systemd socket activation)", func(a string) error {
		addrs = append(addrs, a)
		return nil
	})
	flag.StringVar(&configPath, "config", "", "path to JSON config file")
	flag.StringVar(&providerName, "provider", "log", "upstream DNS backend: log, porkbun, or rfc2136")
	flag.Parse()

	if configPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		os.Exit(1)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	provider, err := newProvider(providerName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "provider: %v\n", err)
		os.Exit(1)
	}

	handler := &updateHandler{keys: cfg.TSIGKeys(), cfg: cfg, provider: provider}
	mux := dns.NewServeMux()
	for _, z := range cfg.Zones {
		mux.Handle(z, handler)
	}

	var servers []*dns.Server

	// Use systemd socket activation if descriptors are available; otherwise
	// fall back to binding the addresses given by -addr.
	if files := activationFiles(); len(files) > 0 {
		for _, f := range files {
			sockType, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
			if err != nil {
				fmt.Fprintf(os.Stderr, "getsockopt on activation fd %s: %v\n", f.Name(), err)
				os.Exit(1)
			}
			srv := newServer(mux)
			switch sockType {
			case unix.SOCK_DGRAM:
				pc, err := net.FilePacketConn(f)
				f.Close()
				if err != nil {
					fmt.Fprintf(os.Stderr, "FilePacketConn on activation fd %s: %v\n", f.Name(), err)
					os.Exit(1)
				}
				srv.PacketConn = pc
			case unix.SOCK_STREAM:
				ln, err := net.FileListener(f)
				f.Close()
				if err != nil {
					fmt.Fprintf(os.Stderr, "FileListener on activation fd %s: %v\n", f.Name(), err)
					os.Exit(1)
				}
				srv.Listener = ln
			default:
				fmt.Fprintf(os.Stderr, "unexpected socket type %d for activation fd %s\n", sockType, f.Name())
				os.Exit(1)
			}
			servers = append(servers, srv)
		}
	} else {
		if len(addrs) == 0 {
			fmt.Fprintln(os.Stderr, "-addr is required without systemd socket activation")
			os.Exit(1)
		}
		for _, addr := range addrs {
			udp := newServer(mux)
			udp.Addr = addr
			udp.Net = "udp"
			tcp := newServer(mux)
			tcp.Addr = addr
			tcp.Net = "tcp"
			servers = append(servers, udp, tcp)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	sdNotify("READY=1")

	// started[i] is closed by NotifyStartedFunc once server i is listening.
	// Servers that fail before reaching the listen loop never close it, so
	// Shutdown (which blocks on an internal exited channel) must be skipped
	// for them.
	started := make([]chan struct{}, len(servers))
	for i, srv := range servers {
		ch := make(chan struct{})
		started[i] = ch
		srv.NotifyStartedFunc = func(_ context.Context) {
			switch {
			case srv.PacketConn != nil:
				log.Printf("listening on %s (UDP)", srv.PacketConn.LocalAddr())
			case srv.Listener != nil:
				log.Printf("listening on %s (TCP)", srv.Listener.Addr())
			case srv.Net == "udp":
				log.Printf("listening on %s (UDP)", srv.Addr)
			default:
				log.Printf("listening on %s (TCP)", srv.Addr)
			}
			close(ch)
		}
	}

	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.ListenAndServe(); err != nil {
				log.Printf("server error: %v", err)
				stop()
			}
		}()
	}

	<-ctx.Done()
	log.Println("shutting down")
	sdNotify("STOPPING=1")
	for i, srv := range servers {
		select {
		case <-started[i]:
			srv.Shutdown(context.Background())
		default:
		}
	}
	wg.Wait()
}
