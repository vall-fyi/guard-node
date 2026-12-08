package main

// Unit tests for the scanner node, against fake servers on 127.0.0.1 (nothing else is contacted): go test ./...

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var bg = context.Background()

const sec2 = 2 * time.Second

// serve: a TCP server on a free port; onConn gets each connection.
func listenT(t *testing.T, onConn func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); onConn(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// replyOnce: answer the first read with reply, then close.
func replyOnce(reply []byte) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 4096)
		if _, err := c.Read(buf); err == nil {
			c.Write(reply)
		}
	}
}

func closedPort(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func want(t *testing.T, got M, exp M) {
	t.Helper()
	for k, v := range exp {
		g := got[k]
		gb, _ := json.Marshal(g)
		vb, _ := json.Marshal(v)
		if string(gb) != string(vb) {
			t.Errorf("%s: got %s, want %s (all: %v)", k, gb, vb, got)
		}
	}
}

func TestRedisMemcachedPostgres(t *testing.T) {
	want(t, runCheck(bg, "redis", "127.0.0.1", listenT(t, replyOnce([]byte("+PONG\r\n"))), sec2), M{"id": "redis", "redis": true, "noAuth": true})
	want(t, runCheck(bg, "redis", "127.0.0.1", listenT(t, replyOnce([]byte("-NOAUTH Authentication required.\r\n"))), sec2), M{"redis": true, "noAuth": false})
	want(t, runCheck(bg, "redis", "127.0.0.1", listenT(t, replyOnce([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))), sec2), M{"redis": false, "noAuth": false})
	want(t, runCheck(bg, "memcached", "127.0.0.1", listenT(t, replyOnce([]byte("VERSION 1.6.21\r\n"))), sec2), M{"memcached": true, "noAuth": true, "version": "1.6.21"})
	auth := func(code uint32) []byte {
		b := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[5:], code)
		return b
	}
	want(t, runCheck(bg, "postgres", "127.0.0.1", listenT(t, replyOnce(auth(0))), sec2), M{"postgres": true, "noAuth": true, "auth": "none"})
	want(t, runCheck(bg, "postgres", "127.0.0.1", listenT(t, replyOnce(auth(10))), sec2), M{"postgres": true, "noAuth": false, "auth": "scram"})
}

func TestSSHAndSMTP(t *testing.T) {
	ssh := listenT(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")); time.Sleep(300 * time.Millisecond) })
	want(t, runCheck(bg, "ssh", "127.0.0.1", ssh, sec2), M{"ssh": true, "banner": "SSH-2.0-OpenSSH_9.6", "protocol": "2.0"})
	smtp := func(starttls bool) int {
		return listenT(t, func(c net.Conn) {
			c.Write([]byte("220 mx.test ESMTP\r\n"))
			buf := make([]byte, 512)
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				if strings.HasPrefix(string(buf[:n]), "EHLO") {
					if starttls {
						c.Write([]byte("250-mx.test\r\n250 STARTTLS\r\n"))
					} else {
						c.Write([]byte("250-mx.test\r\n250 SIZE 1000\r\n"))
					}
				}
			}
		})
	}
	want(t, runCheck(bg, "smtp", "127.0.0.1", smtp(true), sec2), M{"smtp": true, "starttls": true, "banner": "220 mx.test ESMTP"})
	want(t, runCheck(bg, "smtp", "127.0.0.1", smtp(false), sec2), M{"smtp": true, "starttls": false})
}

func selfSigned(t *testing.T, cn string, days int) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Duration(days)*24*time.Hour + time.Hour), DNSNames: []string{cn}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestTLS(t *testing.T) {
	cert := selfSigned(t, "other.example", 5)
	l, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	p := l.Addr().(*net.TCPAddr).Port
	ip := runCheck(bg, "tls", "127.0.0.1", p, 3*time.Second)
	want(t, ip, M{"tls": true, "subject": "other.example", "issuer": "other.example", "trusted": false, "hostnameOk": nil, "trustError": "DEPTH_ZERO_SELF_SIGNED_CERT", "protocol": "TLSv1.3", "legacy": nil})
	if d := ip["daysLeft"].(int); d != 5 {
		t.Errorf("daysLeft %d", d)
	}
	want(t, runCheck(bg, "tls", "localhost", p, 3*time.Second), M{"tls": true, "hostnameOk": false})
	plain := listenT(t, func(c net.Conn) { c.Write([]byte("hello\r\n")) })
	want(t, runCheck(bg, "tls", "127.0.0.1", plain, sec2), M{"tls": false})
}

func TestTLSLegacy(t *testing.T) {
	cert := selfSigned(t, "old.example", 30)
	l, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	got := runCheck(bg, "tls", "127.0.0.1", l.Addr().(*net.TCPAddr).Port, 3*time.Second)
	want(t, got, M{"tls": true, "protocol": "TLSv1.2", "legacy": "TLSv1,TLSv1.1"})
}

func TestRunJobDiscoveryAndSweep(t *testing.T) {
	a, b := listenT(t, func(net.Conn) {}), listenT(t, func(net.Conn) {})
	gone := closedPort(t)
	out := runJob(bg, Job{ID: "2", Host: "127.0.0.1", Ports: []int{a}, TimeoutMs: 1500, Discover: []int{a, b, gone}})
	if rs := out["results"].([]Result); len(rs) != 1 || rs[0].Port != a || !rs[0].Open {
		t.Errorf("results %+v", rs)
	}
	if ds := out["discovered"].([]Result); len(ds) != 1 || ds[0].Port != b {
		t.Errorf("discovered %+v", ds)
	}
	var j Job
	json.Unmarshal([]byte(`{"id":"3","host":"127.0.0.0/30","ports":[],"timeoutMs":800,"sweep":{"hosts":["127.0.0.1","127.0.0.2"],"ports":[`+itoa(a)+`,`+itoa(gone)+`]}}`), &j)
	sw := runJob(bg, j)
	hosts := sw["hosts"].([]M)
	found := false
	for _, h := range hosts {
		if h["ip"] == "127.0.0.1" {
			found = true
			if o := h["open"].([]int); len(o) != 1 || o[0] != a {
				t.Errorf("open %v", o)
			}
		}
	}
	if !found {
		t.Errorf("127.0.0.1 not alive: %v", hosts)
	}
	json.Unmarshal([]byte(`{"id":"4","host":"x","ports":[],"timeoutMs":800,"sweep":{"hosts":["not an ip"],"ports":[80]}}`), &j)
	if e, _ := runJob(bg, j)["error"].(string); !strings.Contains(e, "malformed") {
		t.Errorf("sweep error %q", e)
	}
	if e, _ := runJob(bg, Job{ID: "5", Host: "-oN/x", Ports: []int{80}})["error"].(string); !strings.Contains(e, "malformed") {
		t.Errorf("job error %q", e)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestRunJobChecksOnlyOpen(t *testing.T) {
	redis := listenT(t, replyOnce([]byte("+PONG\r\n")))
	closed := closedPort(t)
	out := runJob(bg, Job{ID: "1", Host: "127.0.0.1", Ports: []int{redis, closed}, TimeoutMs: 1500, Checks: map[string]string{itoa(redis): "redis", itoa(closed): "redis"}})
	for _, r := range out["results"].([]Result) {
		if r.Port == redis && (!r.Open || r.Check["noAuth"] != true) {
			t.Errorf("redis %+v", r)
		}
		if r.Port == closed && (r.Open || r.Check != nil || r.Detail != "ECONNREFUSED") {
			t.Errorf("closed %+v", r)
		}
	}
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"latencyMs":null`) || strings.Contains(string(b), `"discovered"`) {
		t.Errorf("json %s", b)
	}
}

func TestMySQLFTP(t *testing.T) {
	greet := func(ssl bool) []byte {
		rest := make([]byte, 4+8+1+2)
		flags := uint16(0xf7ff)
		if ssl {
			flags = 0xffff
		}
		binary.LittleEndian.PutUint16(rest[13:], flags)
		body := append(append([]byte{10}, "8.0.36\x00"...), rest...)
		return append([]byte{byte(len(body)), 0, 0, 0}, body...)
	}
	want(t, runCheck(bg, "mysql", "127.0.0.1", listenT(t, func(c net.Conn) { c.Write(greet(true)); time.Sleep(200 * time.Millisecond) }), sec2), M{"mysql": true, "version": "8.0.36", "tls": true})
	want(t, runCheck(bg, "mysql", "127.0.0.1", listenT(t, func(c net.Conn) { c.Write(greet(false)); time.Sleep(200 * time.Millisecond) }), sec2), M{"mysql": true, "tls": false})
	ftp := listenT(t, func(c net.Conn) {
		c.Write([]byte("220-Welcome\r\n220 lab FTP\r\n"))
		buf := make([]byte, 512)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			switch s := string(buf[:n]); {
			case strings.HasPrefix(s, "AUTH"):
				c.Write([]byte("502 no TLS\r\n"))
			case strings.HasPrefix(s, "USER"):
				c.Write([]byte("331 password please\r\n"))
			case strings.HasPrefix(s, "PASS"):
				c.Write([]byte("230 logged in\r\n"))
			}
		}
	})
	want(t, runCheck(bg, "ftp", "127.0.0.1", ftp, sec2), M{"ftp": true, "authTls": false, "anonymous": true})
}

func TestBinaryHandshakes(t *testing.T) {
	want(t, runCheck(bg, "mqtt", "127.0.0.1", listenT(t, replyOnce([]byte{0x20, 2, 0, 0})), sec2), M{"mqtt": true, "noAuth": true})
	want(t, runCheck(bg, "mqtt", "127.0.0.1", listenT(t, replyOnce([]byte{0x20, 2, 0, 5})), sec2), M{"mqtt": true, "noAuth": false})
	start := append(append([]byte{1, 0, 0, 0, 0, 0, 30}, "productS\x00\x00\x00\x08RabbitMQ PLAIN AMQPLAIN"...), 0xce)
	want(t, runCheck(bg, "amqp", "127.0.0.1", listenT(t, replyOnce(start)), sec2), M{"amqp": true, "mechanisms": "PLAIN AMQPLAIN"})
	want(t, runCheck(bg, "ldap", "127.0.0.1", listenT(t, replyOnce([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})), sec2), M{"ldap": true, "anonymous": true})
	smb := func(b byte) []byte { return []byte{0, 0, 0, 0x40, b, 0x53, 0x4d, 0x42} }
	want(t, runCheck(bg, "smb", "127.0.0.1", listenT(t, replyOnce(smb(0xff))), sec2), M{"smb": true, "dialect": "SMB1"})
	want(t, runCheck(bg, "smb", "127.0.0.1", listenT(t, replyOnce(smb(0xfe))), sec2), M{"smb": true, "dialect": "SMB2+"})
	rdp := func(sel uint32) []byte {
		b := []byte{3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(b[15:], sel)
		return b
	}
	want(t, runCheck(bg, "rdp", "127.0.0.1", listenT(t, replyOnce(rdp(0))), sec2), M{"rdp": true, "nla": false})
	want(t, runCheck(bg, "rdp", "127.0.0.1", listenT(t, replyOnce(rdp(2))), sec2), M{"rdp": true, "nla": true})
	mongo := listenT(t, replyOnce(append(i32le(40), []byte("....OP_MSG....databases..ok.....")...)))
	want(t, runCheck(bg, "mongodb", "127.0.0.1", mongo, sec2), M{"mongodb": true, "noAuth": true})
}

func TestSNMP(t *testing.T) {
	c, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			c.WriteTo(append(append([]byte{}, buf[:min(20, n)]...), "Linux lab 6.1"...), a)
		}
	}()
	p := c.LocalAddr().(*net.UDPAddr).Port
	got := runCheck(bg, "snmp", "127.0.0.1", p, sec2)
	want(t, got, M{"snmp": true, "publicCommunity": true})
	if d, _ := got["sysDescr"].(string); !strings.HasSuffix(d, "Linux lab 6.1") {
		t.Errorf("sysDescr %q", d)
	}
}

func TestGenericAndControlPlaneAndES(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "lab/1.0")
		if r.URL.Path == "/" {
			w.Write([]byte(`{"cluster_name":"c1","version":{"number":"8.1.0"}}`))
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	p := srv.Listener.Addr().(*net.TCPAddr).Port
	g := runCheck(bg, "generic", "127.0.0.1", p, sec2)
	if h, _ := g["http"].(string); !strings.HasPrefix(h, "HTTP/1.0 200 OK; server lab/1.0") {
		t.Errorf("generic %v", g)
	}
	want(t, runCheck(bg, "controlplane", "127.0.0.1", p, sec2), M{"controlplane": false})
	want(t, runCheck(bg, "elasticsearch", "127.0.0.1", p, sec2), M{"elasticsearch": true, "noAuth": true, "version": "8.1.0"})
	want(t, runCheck(bg, "generic", "127.0.0.1", listenT(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-test\r\n")); time.Sleep(200 * time.Millisecond) }), sec2), M{"banner": "SSH-2.0-test"})
}

func TestAssertions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-powered-by", "lab")
		w.Write([]byte("ok DEBUG"))
	}))
	t.Cleanup(srv.Close)
	p := srv.Listener.Addr().(*net.TCPAddr).Port
	var e M
	json.Unmarshal([]byte(`{"status":[200],"bodyNotContains":["DEBUG"],"headersAbsent":["x-powered-by"],"headersExist":["strict-transport-security"]}`), &e)
	a := runAssertion(bg, Assertion{ID: "1", Protocol: "http", Port: &p, Method: "GET", Path: "/health", Expect: e}, "127.0.0.1", sec2)
	if a["passed"] != false || len(a["failures"].([]string)) != 3 {
		t.Errorf("assertion %v", a)
	}
	a = runAssertion(bg, Assertion{ID: "2", Protocol: "tcp", Port: &p, Expect: M{"reachable": true}}, "127.0.0.1", sec2)
	if a["passed"] != true {
		t.Errorf("tcp assertion %v", a)
	}
}

func TestNmapArgsAndXML(t *testing.T) {
	isRoot = false
	five := 5
	a, _ := nmapArgs("10.0.0.5", NmapSpec{TCP: "22,80", UDP: []int{53, 161}, SV: true, VersionIntensity: &five, Timing: 4}, false, nil)
	s := strings.Join(a, " ")
	if !strings.Contains(s, "--unprivileged") || !strings.Contains(s, "-sT") || strings.Contains(s, "-sU") || !strings.HasSuffix(s, "-- 10.0.0.5") {
		t.Errorf("args %s", s)
	}
	a, _ = nmapArgs("10.0.0.5", NmapSpec{TCP: "80", UDP: []int{161}}, true, nil)
	if s := strings.Join(a, " "); !strings.Contains(s, "-sU") || !strings.Contains(s, "--privileged") || !strings.Contains(s, "T:80,U:161") {
		t.Errorf("raw args %s", s)
	}
	if a, _ := nmapArgs("2001:db8::1", NmapSpec{TCP: "80"}, false, nil); !strings.Contains(strings.Join(a, " "), "-6") {
		t.Error("no -6")
	}
	if _, err := nmapArgs("-oN/etc/x", NmapSpec{TCP: "80"}, false, nil); err == nil {
		t.Error("unsafe target accepted")
	}
	if _, err := nmapArgs("10.0.0.5", NmapSpec{TCP: "80;rm"}, false, nil); err == nil {
		t.Error("unsafe ports accepted")
	}
	xml := `<nmaprun><host><ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.18.0" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service></port>
<port protocol="udp" portid="161"><state state="open|filtered"/><service name="snmp" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="A &amp; B"/><script id="ssl-enum-ciphers" output=""><table key="TLSv1.2"></table><elem key="least strength">C</elem></script></port></ports></host></nmaprun>`
	sv := parseNmapXML(xml)
	if len(sv) != 3 || sv[0].Port != 80 || *sv[0].Product != "nginx" || *sv[0].Version != "1.18.0" || sv[0].CPE[0] != "cpe:/a:igor_sysoev:nginx:1.18.0" {
		t.Errorf("svc0 %+v", sv)
	}
	if sv[1].Proto != "udp" || sv[1].State != "open|filtered" || *sv[1].Name != "snmp" {
		t.Errorf("svc1 %+v", sv[1])
	}
	if *sv[2].Tunnel != "ssl" || *sv[2].Product != "A & B" || *sv[2].TLSLeast != "C" || sv[2].TLSVersions[0] != "TLSv1.2" {
		t.Errorf("svc2 %+v", sv[2])
	}
}

func TestNmapDeepScanLocal(t *testing.T) {
	if _, err := exec.LookPath("nmap"); err != nil {
		t.Skip("nmap not installed")
	}
	detectCaps()
	p := listenT(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")); time.Sleep(time.Second) })
	out := runJob(bg, Job{ID: "d", Host: "127.0.0.1", Ports: []int{p}, TimeoutMs: 2000, Nmap: &NmapSpec{TCP: itoa(p), SV: true, Timing: 4, DeadlineMs: 120_000}, Validators: true, ServiceChecks: map[string]string{"ssh": "ssh"}})
	rs := out["results"].([]Result)
	if !rs[0].Open || rs[0].Service == nil || deref(rs[0].Service.Name) != "ssh" || rs[0].Check["ssh"] != true {
		t.Errorf("deep %+v", rs[0])
	}
}

// ---- signatures and self-update ----

func testKey(t *testing.T) (secret string) {
	dir := t.TempDir()
	secret = filepath.Join(dir, "k")
	run := func(args ...string) {
		out, err := exec.Command("go", append([]string{"run", "./cmd/guard-sign"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("guard-sign %v: %s", args, out)
		}
	}
	run("keygen", secret, filepath.Join(dir, "k.pub"))
	pub, _ := os.ReadFile(filepath.Join(dir, "k.pub"))
	old := PublicKeyText
	PublicKeyText = string(pub)
	t.Cleanup(func() { PublicKeyText = old })
	return secret
}

func sign(t *testing.T, secret, file string) []byte {
	out, err := exec.Command("go", "run", "./cmd/guard-sign", "sign", secret, file).CombinedOutput()
	if err != nil {
		t.Fatalf("sign: %s", out)
	}
	b, _ := os.ReadFile(file + ".minisig")
	return b
}

func TestMinisign(t *testing.T) {
	if _, _, err := publicKey(); err != nil {
		t.Fatal("embedded key:", err)
	}
	secret := testKey(t)
	f := filepath.Join(t.TempDir(), "SHA256SUMS")
	os.WriteFile(f, []byte("abc  guard-node-linux-amd64\n# version 9.9.9\n"), 0o644)
	sig := sign(t, secret, f)
	data, _ := os.ReadFile(f)
	if err := verifyMinisig(data, sig); err != nil {
		t.Fatal(err)
	}
	if err := verifyMinisig(append(data, 'x'), sig); err == nil {
		t.Error("tampered data accepted")
	}
	bad := strings.Replace(string(sig), "9.9.9", "6.6.6", 1)
	lines := strings.Split(string(sig), "\n")
	lines[2] = "trusted comment: something else"
	if verifyMinisig(data, []byte(strings.Join(lines, "\n"))) == nil || bad == "" {
		t.Error("changed trusted comment accepted")
	}
	if sum, ver, err := signedSum(data, sig, "guard-node-linux-amd64"); err != nil || sum != "abc" || ver != "9.9.9" {
		t.Errorf("signedSum %s %s %v", sum, ver, err)
	}
	if !newer("1.0.10", "1.0.9") || newer("1.0.0", "1.0.0") || newer("0.9", "1.0.0") || newer("9.0.0", "dev") {
		t.Error("newer")
	}
}

func TestSelfUpdate(t *testing.T) {
	secret := testKey(t)
	dir := t.TempDir()
	bin := []byte("#!/bin/sh\necho new\n")
	h := sha256.Sum256(bin)
	sums := filepath.Join(dir, "SHA256SUMS")
	os.WriteFile(sums, []byte(hex.EncodeToString(h[:])+"  "+assetName()+"\n# version 9.9.9\n"), 0o644)
	sig := sign(t, secret, sums)
	sumsB, _ := os.ReadFile(sums)
	var tamper atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/node/download/SHA256SUMS":
			w.Write(sumsB)
		case "/node/download/SHA256SUMS.minisig":
			w.Write(sig)
		case "/node/download/" + platform():
			if tamper.Load() {
				w.Write([]byte("evil"))
			} else {
				w.Write(bin)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	cfg.Base = srv.URL
	// selfUpdate swaps os.Executable(): run it against a copy of the test binary via a helper process.
	exe, _ := os.Executable()
	cp := filepath.Join(dir, "node.test")
	b, _ := os.ReadFile(exe)
	os.WriteFile(cp, b, 0o755)
	runHelper := func() string {
		cmd := exec.Command(cp, "-test.run=TestHelperUpdate")
		cmd.Env = append(os.Environ(), "HELPER_UPDATE=1", "HELPER_BASE="+srv.URL, "HELPER_PUB="+PublicKeyText)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	tamper.Store(true)
	if out := runHelper(); !strings.Contains(out, "doesn't match its signed checksum") {
		t.Errorf("tampered download: %s", out)
	}
	tamper.Store(false)
	if out := runHelper(); !strings.Contains(out, "UPDATED") {
		t.Errorf("update: %s", out)
	}
	if got, _ := os.ReadFile(cp); string(got) != string(bin) {
		t.Error("executable not replaced")
	}
}

func TestHelperUpdate(t *testing.T) {
	if os.Getenv("HELPER_UPDATE") != "1" {
		t.Skip("helper")
	}
	cfg.Base, PublicKeyText = os.Getenv("HELPER_BASE"), os.Getenv("HELPER_PUB")
	if err := selfUpdate(bg, "9.9.9"); err != nil {
		os.Stdout.WriteString("ERR " + err.Error() + "\n")
		return
	}
	os.Stdout.WriteString("UPDATED\n")
}
