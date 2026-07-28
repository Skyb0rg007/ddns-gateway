package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

var gatewayBinary string

func TestMain(m *testing.M) {
	tempDir, err := os.MkdirTemp("", "ddns-gateway-binary-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	_, sourceFile, _, _ := runtime.Caller(0)
	projectRoot := filepath.Dir(filepath.Dir(sourceFile))
	gatewayBinary = filepath.Join(tempDir, "ddns-gateway")
	build := exec.Command("go", "build", "-o", gatewayBinary, "./cmd/ddns-gateway")
	build.Dir = projectRoot
	if output, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build ddns-gateway: %v\n%s", err, output)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(tempDir)
	os.Exit(code)
}

type gatewayProcess struct {
	cmd   *exec.Cmd
	lines chan string
	done  chan struct{}

	mu      sync.Mutex
	log     bytes.Buffer
	waitErr error
}

func startGateway(t *testing.T) (*gatewayProcess, string, string, []byte) {
	t.Helper()
	secret := []byte("binary-test-secret-0123456789")
	configPath := filepath.Join(t.TempDir(), "config.json")
	config := fmt.Sprintf(`{
		"zones":["example.com."],
		"tsigs":{"binary-key":{"secret":%q,"algorithm":"hmac-sha256."}},
		"rules":[
			{"key":"binary-key","name":"host.example.com.","type":["A"],"action":["add"]},
			{"key":"binary-key","name":"host.example.com.","type":["ANY"],"action":["delete"]}
		]
	}`, base64.StdEncoding.EncodeToString(secret))
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(gatewayBinary,
		"-config", configPath,
		"-provider", "log",
		"-addr", "127.0.0.1:0",
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	process := &gatewayProcess{
		cmd:   cmd,
		lines: make(chan string, 64),
		done:  make(chan struct{}),
	}
	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			line := scanner.Text()
			process.mu.Lock()
			process.log.WriteString(line)
			process.log.WriteByte('\n')
			process.mu.Unlock()
			process.lines <- line
		}
		close(process.lines)
	}()
	go func() {
		err := cmd.Wait()
		process.mu.Lock()
		process.waitErr = err
		process.mu.Unlock()
		close(process.done)
	}()
	t.Cleanup(func() {
		process.stop(t)
	})

	udpAddr, tcpAddr := process.waitForListeners(t)
	return process, udpAddr, tcpAddr, secret
}

func (p *gatewayProcess) waitForListeners(t *testing.T) (udpAddr, tcpAddr string) {
	t.Helper()
	listening := regexp.MustCompile(`listening on (\S+) \((UDP|TCP)\)`)
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for udpAddr == "" || tcpAddr == "" {
		select {
		case line, ok := <-p.lines:
			if !ok {
				t.Fatalf("gateway exited before listeners started:\n%s", p.output())
			}
			match := listening.FindStringSubmatch(line)
			if len(match) != 3 {
				continue
			}
			if match[2] == "UDP" {
				udpAddr = match[1]
			} else {
				tcpAddr = match[1]
			}
		case <-p.done:
			t.Fatalf("gateway exited before listeners started: %v\n%s", p.err(), p.output())
		case <-deadline.C:
			t.Fatalf("timed out waiting for listeners:\n%s", p.output())
		}
	}
	return udpAddr, tcpAddr
}

func (p *gatewayProcess) waitForLog(t *testing.T, substring string) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case line, ok := <-p.lines:
			if !ok {
				t.Fatalf("gateway output ended waiting for %q:\n%s", substring, p.output())
			}
			if strings.Contains(line, substring) {
				return
			}
		case <-p.done:
			t.Fatalf("gateway exited waiting for %q: %v\n%s", substring, p.err(), p.output())
		case <-deadline.C:
			t.Fatalf("timed out waiting for log %q:\n%s", substring, p.output())
		}
	}
}

func (p *gatewayProcess) stop(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
		if err := p.err(); err != nil {
			t.Errorf("gateway exited unexpectedly: %v\n%s", err, p.output())
		}
		return
	default:
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("signal gateway: %v", err)
		return
	}
	select {
	case <-p.done:
		if err := p.err(); err != nil {
			t.Errorf("gateway shutdown: %v\n%s", err, p.output())
		}
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Errorf("gateway did not stop after SIGTERM:\n%s", p.output())
	}
}

func (p *gatewayProcess) err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

func (p *gatewayProcess) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.String()
}

func TestBinaryServesAuthenticatedUpdatesOverUDPAndTCP(t *testing.T) {
	process, udpAddr, tcpAddr, secret := startGateway(t)
	for _, tc := range []struct {
		name    string
		network string
		address string
		ip      string
	}{
		{name: "UDP", network: "udp", address: udpAddr, ip: "192.0.2.10"},
		{name: "TCP", network: "tcp", address: tcpAddr, ip: "192.0.2.11"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := exchangeUpdate(t, tc.network, tc.address, secret, true, tc.ip)
			if reply.Rcode != dns.RcodeSuccess {
				t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[reply.Rcode])
			}
			process.waitForLog(t, `Apply zone="example.com." operations=1`)
		})
	}
}

func TestBinaryRejectsUnsignedUpdate(t *testing.T) {
	process, udpAddr, _, secret := startGateway(t)
	reply := exchangeUpdate(t, "udp", udpAddr, secret, false, "192.0.2.20")
	if reply.Rcode != dns.RcodeNotAuth {
		t.Fatalf("rcode = %s, want NOTAUTH", dns.RcodeToString[reply.Rcode])
	}
	process.waitForLog(t, `status=unauthenticated reason="TSIG is required"`)
}

func TestBinaryRejectsInvalidStartupArguments(t *testing.T) {
	t.Run("missing config", func(t *testing.T) {
		cmd := exec.Command(gatewayBinary, "-addr", "127.0.0.1:0")
		output, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatal("gateway succeeded without -config")
		}
		if !strings.Contains(string(output), "-config is required") {
			t.Fatalf("output = %q", output)
		}
	})

	t.Run("invalid configuration", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "invalid.json")
		if err := os.WriteFile(configPath, []byte(`{"zones":["example.com."],"unknown":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(gatewayBinary, "-config", configPath, "-addr", "127.0.0.1:0")
		output, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatal("gateway accepted invalid configuration")
		}
		if !strings.Contains(string(output), "unknown field") {
			t.Fatalf("output = %q", output)
		}
	})
}

func exchangeUpdate(t *testing.T, network, address string, secret []byte, signed bool, ip string) *dns.Msg {
	t.Helper()
	msg := dns.NewMsg("example.com.", dns.TypeSOA)
	msg.Opcode = dns.OpcodeUpdate
	rr, err := dns.New("host.example.com. 300 IN A " + ip)
	if err != nil {
		t.Fatal(err)
	}
	msg.Ns = append(msg.Ns, rr)

	var requestMAC string
	if signed {
		msg.Pseudo = append(msg.Pseudo, dns.NewTSIG("binary-key.", dns.HmacSHA256, 300))
		options := &dns.TSIGOption{}
		if err := dns.TSIGSign(msg, dns.HmacTSIG{Secret: secret}, options); err != nil {
			t.Fatalf("sign request: %v", err)
		}
		requestMAC = options.RequestMAC
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reply, err := dns.Exchange(ctx, msg, network, address)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if signed {
		options := &dns.TSIGOption{RequestMAC: requestMAC}
		if err := dns.TSIGVerify(reply, dns.HmacTSIG{Secret: secret}, options); err != nil {
			t.Fatalf("verify response TSIG: %v", err)
		}
	}
	return reply
}
