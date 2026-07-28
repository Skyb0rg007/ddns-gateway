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
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/sys/unix"

	"github.com/Skyb0rg007/ddns-gateway/internal/config"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/provider"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

type updateHandler struct {
	// keys maps TSIG key name (e.g. "mykey.") to its signer.
	keys     map[string]config.Key
	cfg      *config.Config
	provider dnsapi.Provider
	sem      chan struct{}
}

func (h *updateHandler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	// logLine is set at every return path and emitted once via defer.
	start := time.Now()
	var logLine string
	rcode := uint16(dns.RcodeSuccess)
	defer func() {
		log.Printf("request_id=%04x from=%s rcode=%s duration=%s %s",
			r.ID, w.RemoteAddr(), dns.RcodeToString[rcode], time.Since(start).Round(time.Microsecond), logLine)
	}()

	if err := r.Unpack(); err != nil {
		rcode = dns.RcodeFormatError
		logLine = fmt.Sprintf("status=invalid reason=%q", "unpack: "+err.Error())
		sendRcode(w, r, rcode, tsigResponseState{})
		return
	}

	if r.Opcode != dns.OpcodeUpdate {
		rcode = dns.RcodeRefused
		logLine = fmt.Sprintf("status=invalid reason=%q", dns.OpcodeToString[r.Opcode]+" is not UPDATE")
		sendRcode(w, r, rcode, tsigResponseState{})
		return
	}

	// Authentication is mandatory: provider credentials must never be exposed
	// through an unsigned UPDATE path.
	tsig, err := requestTSIG(r)
	if err != nil {
		rcode = dns.RcodeFormatError
		logLine = fmt.Sprintf("status=invalid reason=%q", err.Error())
		sendRcode(w, r, rcode, tsigResponseState{})
		return
	}
	if tsig == nil {
		rcode = dns.RcodeNotAuth
		logLine = fmt.Sprintf("status=unauthenticated reason=%q", "TSIG is required")
		sendRcode(w, r, rcode, tsigResponseState{})
		return
	}
	var tsigState tsigResponseState
	keyName := dnsutil.Canonical(tsig.Header().Name)
	key, ok := h.keys[keyName]
	if !ok || dnsutil.Canonical(tsig.Algorithm) != key.Algorithm {
		rcode = dns.RcodeNotAuth
		logLine = fmt.Sprintf("status=unauthenticated key=%q reason=%q", keyName, "unknown TSIG key or algorithm")
		sendTSIGError(w, r, tsig, dns.RcodeBadKey)
		return
	}
	opts := &dns.TSIGOption{}
	if err := dns.TSIGVerify(r, key.Signer, opts); err != nil {
		rcode = dns.RcodeNotAuth
		logLine = fmt.Sprintf("status=unauthenticated key=%q reason=%q", keyName, "TSIG verify: "+err.Error())
		switch {
		case errors.Is(err, dns.ErrTime):
			// BADTIME: the key is valid, so the response is signed and
			// carries the server's time for the client to correct and retry.
			sendBadTime(w, r, tsig, key.Signer)
		case errors.Is(err, dns.ErrKey):
			sendTSIGError(w, r, tsig, dns.RcodeBadKey)
		default:
			sendTSIGError(w, r, tsig, dns.RcodeBadSig)
		}
		return
	}
	tsigState = tsigResponseState{
		keyName:    keyName,
		algorithm:  key.Algorithm,
		signer:     key.Signer,
		requestMAC: opts.RequestMAC,
	}

	upd, err := update.Parse(r)
	if err != nil {
		rcode = update.Rcode(err)
		logLine = fmt.Sprintf("status=invalid reason=%q", "parse: "+err.Error())
		sendRcode(w, r, rcode, tsigState)
		return
	}

	// Check per-TSIG authorization for each operation.
	for _, op := range upd.Ops {
		rrType := dns.RRToType(op.RR)
		rrName := op.RR.Header().Name
		if !h.cfg.Authorized(keyName, rrName, rrType, opAction(op.Kind)) {
			rcode = dns.RcodeRefused
			logLine = fmt.Sprintf("status=unauthorized key=%q name=%q type=%s action=%s",
				keyName, rrName, dns.TypeToString[rrType], opAction(op.Kind))
			sendRcode(w, r, rcode, tsigState)
			return
		}
	}

	if h.sem != nil {
		select {
		case h.sem <- struct{}{}:
			defer func() { <-h.sem }()
		case <-ctx.Done():
			rcode = dns.RcodeServerFailure
			logLine = fmt.Sprintf("status=error key=%q reason=%q", keyName, ctx.Err())
			sendRcode(w, r, rcode, tsigState)
			return
		default:
			rcode = dns.RcodeServerFailure
			logLine = fmt.Sprintf("status=busy key=%q", keyName)
			sendRcode(w, r, rcode, tsigState)
			return
		}
	}

	if err := h.provider.Apply(ctx, upd); err != nil {
		rcode = dnsapi.Rcode(err)
		logLine = fmt.Sprintf("status=error key=%q reason=%q", keyName, err.Error())
		sendRcode(w, r, rcode, tsigState)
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

// requestTSIG enforces RFC 8945's placement and uniqueness requirements.
func requestTSIG(r *dns.Msg) (*dns.TSIG, error) {
	var found *dns.TSIG
	for i, rr := range r.Pseudo {
		if t, ok := rr.(*dns.TSIG); ok {
			if found != nil {
				return nil, errors.New("multiple TSIG records")
			}
			if i != len(r.Pseudo)-1 {
				return nil, errors.New("TSIG is not the final additional record")
			}
			found = t
		}
	}
	return found, nil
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
	if strings.HasPrefix(socketAddr.Name, "@") {
		socketAddr.Name = "\x00" + socketAddr.Name[1:]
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
	var maxConcurrentUpdates int

	flag.Func("addr", "listen address for both UDP and TCP (repeatable; not required with systemd socket activation)", func(a string) error {
		addrs = append(addrs, a)
		return nil
	})
	flag.StringVar(&configPath, "config", "", "path to JSON config file")
	flag.StringVar(&providerName, "provider", "log", "upstream DNS backend: log, porkbun, or rfc2136")
	flag.IntVar(&maxConcurrentUpdates, "max-concurrent-updates", 32, "maximum updates executing against the provider")
	flag.Parse()

	if configPath == "" {
		fmt.Fprintln(os.Stderr, "-config is required")
		os.Exit(1)
	}
	if maxConcurrentUpdates < 1 {
		fmt.Fprintln(os.Stderr, "-max-concurrent-updates must be at least 1")
		os.Exit(1)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	provider, err := provider.New(providerName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "provider: %v\n", err)
		os.Exit(1)
	}

	handler := &updateHandler{
		keys:     cfg.TSIGKeys(),
		cfg:      cfg,
		provider: provider,
		sem:      make(chan struct{}, maxConcurrentUpdates),
	}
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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

	allStarted := true
	for _, ch := range started {
		select {
		case <-ch:
		case <-ctx.Done():
			allStarted = false
		}
		if !allStarted {
			break
		}
	}
	if allStarted {
		if err := sdNotify("READY=1"); err != nil {
			log.Printf("systemd READY notification failed: %v", err)
		}
	}

	<-ctx.Done()
	log.Println("shutting down")
	if err := sdNotify("STOPPING=1"); err != nil {
		log.Printf("systemd STOPPING notification failed: %v", err)
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	for i, srv := range servers {
		select {
		case <-started[i]:
			srv.Shutdown(shutdownCtx)
			if err := shutdownCtx.Err(); err != nil {
				log.Printf("server shutdown deadline exceeded: %v", err)
			}
		default:
		}
	}
	wg.Wait()
}
