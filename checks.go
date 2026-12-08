package main

// Service checks (validators): the smallest read-only handshake that says what answers and whether it asks for
// credentials. Guard picks one per open port (job.checks: port → id, or by nmap's service name). Nothing is written, no
// data is read, no password is tried.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type M = map[string]any

// targetClient makes HTTP(S) requests to targets: never through a proxy, no certificate checks (the TLS check judges
// certificates), no redirects followed.
func targetClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{Proxy: nil, DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
			DisableKeepAlives: true, ResponseHeaderTimeout: timeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func isIPAddr(h string) bool { return net.ParseIP(h) != nil }
func isIPv6(h string) bool  { ip := net.ParseIP(h); return ip != nil && ip.To4() == nil }

func urlOf(scheme, host string, port int, path string) string {
	return scheme + "://" + hostPort(host, port) + path
}

var tlsNames = map[uint16]string{tls.VersionTLS10: "TLSv1", tls.VersionTLS11: "TLSv1.1", tls.VersionTLS12: "TLSv1.2", tls.VersionTLS13: "TLSv1.3"}

type hello struct {
	state *tls.ConnectionState
	err   string
}

// allSuites: every suite Go can speak, so legacy-protocol probes don't fail on cipher choice alone.
func allSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// tlsHello: one handshake. ver (non-zero) limits the protocol offered (legacy-protocol probes).
func tlsHello(ctx context.Context, host string, port int, d time.Duration, ver uint16) hello {
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	if !isIPAddr(host) {
		cfg.ServerName = host
	}
	if ver != 0 {
		cfg.MinVersion, cfg.MaxVersion, cfg.CipherSuites = ver, ver, allSuites()
	}
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	c, err := (&tls.Dialer{NetDialer: dialer, Config: cfg}).DialContext(cctx, "tcp", hostPort(host, port))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return hello{err: "no TLS handshake in time"}
		}
		return hello{err: cut(err.Error(), 100)}
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	return hello{state: &st}
}

// trustCode names why a chain isn't trusted, like OpenSSL does (the codes Guard's findings quote).
func trustCode(err error) string {
	var ui x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return "CERT_HAS_EXPIRED"
	case errors.As(err, &ui):
		if ui.Cert != nil && bytes.Equal(ui.Cert.RawIssuer, ui.Cert.RawSubject) {
			return "DEPTH_ZERO_SELF_SIGNED_CERT"
		}
		return "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
	}
	return cut(err.Error(), 80)
}

// tlsCheck: protocol, cipher, legacy protocols still accepted, certificate expiry, issuer, host-name match, trust.
func tlsCheck(ctx context.Context, host string, port int, d time.Duration) M {
	h := tlsHello(ctx, host, port, d, 0)
	if h.state == nil || len(h.state.PeerCertificates) == 0 {
		e := h.err
		if e == "" {
			e = "no certificate"
		}
		return M{"id": "tls", "tls": false, "error": e}
	}
	st := h.state
	leaf := st.PeerCertificates[0]
	proto := tlsNames[st.Version]
	var legacy []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if v != st.Version && tlsHello(ctx, host, port, min(d, 3*time.Second), v).state != nil {
			legacy = append(legacy, tlsNames[v])
		}
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{Intermediates: inter})
	var trustErr any
	if verr != nil {
		trustErr = trustCode(verr)
	}
	var hostOK any
	if !isIPAddr(host) {
		hostOK = leaf.VerifyHostname(host) == nil
	}
	first := func(xs []string) any {
		if len(xs) > 0 {
			return xs[0]
		}
		return nil
	}
	issuer := first(leaf.Issuer.Organization)
	if issuer == nil && leaf.Issuer.CommonName != "" {
		issuer = leaf.Issuer.CommonName
	}
	var subject any
	if leaf.Subject.CommonName != "" {
		subject = leaf.Subject.CommonName
	}
	var leg any
	if len(legacy) > 0 {
		leg = strings.Join(legacy, ",")
	}
	return M{"id": "tls", "tls": true, "protocol": proto, "cipher": tls.CipherSuiteName(st.CipherSuite), "legacy": leg,
		"validTo": leaf.NotAfter.UTC().Format("2006-01-02T15:04:05.000Z"), "daysLeft": int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24)),
		"issuer": issuer, "subject": subject, "hostnameOk": hostOK, "trusted": verr == nil, "trustError": trustErr}
}

// pgCheck: PostgreSQL startup as user "guard": AuthenticationOk (0) without a password means trust auth.
func pgCheck(ctx context.Context, host string, port int, d time.Duration) M {
	params := []byte("user\x00guard\x00database\x00guard\x00application_name\x00vall-guard\x00\x00")
	pkt := make([]byte, 8+len(params))
	binary.BigEndian.PutUint32(pkt[0:], uint32(len(pkt)))
	binary.BigEndian.PutUint32(pkt[4:], 196608)
	copy(pkt[8:], params)
	b := talk(ctx, host, port, d, [][]byte{pkt}, func(b []byte) bool { return len(b) >= 9 })
	if len(b) >= 9 && b[0] == 'R' {
		code := int32(binary.BigEndian.Uint32(b[5:9]))
		auth := map[int32]string{0: "none", 3: "password", 5: "md5", 10: "scram"}[code]
		if auth == "" {
			auth = fmt.Sprintf("method %d", code)
		}
		return M{"id": "postgres", "postgres": true, "auth": auth, "noAuth": code == 0}
	}
	if len(b) > 5 && b[0] == 'E' {
		msg := cut(safe(b[5:]), 160)
		return M{"id": "postgres", "postgres": true, "error": msg, "noAuth": regexp.MustCompile(`role .* does not exist|database .* does not exist`).MatchString(msg)}
	}
	return M{"id": "postgres", "postgres": false}
}

func i32le(n int) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, uint32(n)); return b }
func cstr(s string) []byte { return append([]byte(s), 0) }

// mongoCheck: listDatabases over OP_MSG; answered without "Unauthorized" means no auth.
func mongoCheck(ctx context.Context, host string, port int, d time.Duration) M {
	els := bytes.Join([][]byte{{0x10}, cstr("listDatabases"), i32le(1), {0x10}, cstr("nameOnly"), i32le(1), {0x02}, cstr("$db"), i32le(6), cstr("admin")}, nil)
	doc := bytes.Join([][]byte{i32le(len(els) + 5), els, {0}}, nil)
	body := bytes.Join([][]byte{i32le(0), {0}, doc}, nil)
	msg := bytes.Join([][]byte{i32le(16 + len(body)), i32le(1), i32le(0), i32le(2013), body}, nil)
	b := talk(ctx, host, port, d, [][]byte{msg}, func(b []byte) bool { return len(b) >= 4 && len(b) >= int(binary.LittleEndian.Uint32(b)) })
	if len(b) < 16 {
		return M{"id": "mongodb", "mongodb": false}
	}
	t := latin1(b)
	return M{"id": "mongodb", "mongodb": true, "noAuth": strings.Contains(t, "databases") && !regexp.MustCompile(`Unauthorized|requires authentication`).MatchString(t)}
}

// mysqlCheck: MySQL speaks first: protocol 10 greeting with the version and capability flags (CLIENT_SSL = 0x0800).
func mysqlCheck(ctx context.Context, host string, port int, d time.Duration) M {
	b := talk(ctx, host, port, d, nil, func(b []byte) bool {
		return len(b) >= 4 && len(b) >= 4+int(uint32(b[0])|uint32(b[1])<<8|uint32(b[2])<<16)
	})
	if len(b) < 6 {
		return M{"id": "mysql", "mysql": false}
	}
	if b[4] == 0xff {
		e := ""
		if len(b) > 7 {
			e = cut(safe(b[7:]), 100)
		}
		return M{"id": "mysql", "mysql": true, "blocked": true, "error": e}
	}
	if b[4] != 10 {
		return M{"id": "mysql", "mysql": false}
	}
	end := bytes.IndexByte(b[5:], 0)
	var ver any
	if end > 0 {
		ver = cut(latin1(b[5:5+end]), 60)
	}
	end += 5
	capAt := end + 1 + 4 + 8 + 1
	var tlsOn any
	if end > 5 && len(b) >= capAt+2 {
		tlsOn = binary.LittleEndian.Uint16(b[capAt:])&0x0800 != 0
	}
	return M{"id": "mysql", "mysql": true, "version": ver, "tls": tlsOn}
}

var code2xx, code3xx = regexp.MustCompile(`^2\d\d`), regexp.MustCompile(`^3\d\d`)

// ftpCheck: greeting, AUTH TLS, then the published anonymous account (no directory listed, nothing downloaded).
func ftpCheck(ctx context.Context, host string, port int, d time.Duration) M {
	r := dialogue(ctx, host, port, d, func(rs []string) string {
		last := rs[len(rs)-1]
		switch len(rs) {
		case 1:
			if code2xx.MatchString(last) {
				return "AUTH TLS\r\n"
			}
		case 2:
			return "USER anonymous\r\n"
		case 3:
			if code3xx.MatchString(last) {
				return "PASS guard@vall.fyi\r\n"
			}
		}
		return ""
	})
	if len(r) == 0 || !code2xx.MatchString(r[0]) {
		return M{"id": "ftp", "ftp": false}
	}
	at := func(i int) string {
		if i < len(r) {
			return r[i]
		}
		return ""
	}
	return M{"id": "ftp", "ftp": true, "banner": cut(r[0], 100), "authTls": code2xx.MatchString(at(1)), "anonymous": code3xx.MatchString(at(2)) && code2xx.MatchString(at(3))}
}

// mqttCheck: MQTT 3.1.1 CONNECT with a clean session and no credentials; CONNACK 0 = anonymous accepted.
func mqttCheck(ctx context.Context, host string, port int, d time.Duration) M {
	id := "vall-guard"
	v := []byte{0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 60}
	payload := append([]byte{0, byte(len(id))}, id...)
	pkt := append(append([]byte{0x10, byte(len(v) + len(payload))}, v...), payload...)
	b := talk(ctx, host, port, d, [][]byte{pkt}, func(b []byte) bool { return len(b) >= 4 })
	if len(b) < 4 || b[0] != 0x20 {
		return M{"id": "mqtt", "mqtt": false}
	}
	return M{"id": "mqtt", "mqtt": true, "returnCode": int(b[3]), "noAuth": b[3] == 0}
}

var (
	amqpProduct = regexp.MustCompile(`(?s)product.{2,6}?([A-Za-z][\w ]{2,20})`)
	amqpVersion = regexp.MustCompile(`(?s)version.{2,6}?(\d[\d.]+)`)
	amqpMechs   = regexp.MustCompile(`PLAIN|AMQPLAIN|EXTERNAL|CRAM-MD5|SCRAM-SHA-\d+`)
)

// amqpCheck: AMQP 0-9-1 header → Connection.Start: product, version and auth mechanisms (no login).
func amqpCheck(ctx context.Context, host string, port int, d time.Duration) M {
	b := talk(ctx, host, port, d, [][]byte{{'A', 'M', 'Q', 'P', 0, 0, 9, 1}}, func(b []byte) bool {
		return len(b) >= 7 && len(b) >= 8+int(binary.BigEndian.Uint32(b[3:7]))
	})
	if len(b) < 8 || b[0] != 1 {
		return M{"id": "amqp", "amqp": false}
	}
	t := latin1(b)
	out := M{"id": "amqp", "amqp": true, "product": nil, "version": nil, "mechanisms": nil}
	if m := amqpProduct.FindStringSubmatch(t); m != nil {
		out["product"] = strings.TrimSpace(m[1])
	}
	if m := amqpVersion.FindStringSubmatch(t); m != nil {
		out["version"] = m[1]
	}
	if ms := amqpMechs.FindAllString(t, -1); len(ms) > 0 {
		out["mechanisms"] = strings.Join(ms, " ")
	}
	return out
}

// ldapCheck: LDAP v3 anonymous simple bind (empty DN and password): result 0 = readable without credentials.
func ldapCheck(ctx context.Context, host string, port int, d time.Duration) M {
	req := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	b := talk(ctx, host, port, d, [][]byte{req}, func(b []byte) bool {
		i := bytes.IndexByte(b, 0x61)
		return len(b) >= 7 && i >= 0 && len(b) > i+4
	})
	if len(b) < 7 || b[0] != 0x30 {
		return M{"id": "ldap", "ldap": false}
	}
	var code any
	if at := bytes.IndexByte(b, 0x61); at >= 0 && len(b) > at+4 {
		code = int(b[at+4])
	}
	return M{"id": "ldap", "ldap": true, "resultCode": code, "anonymous": code == 0}
}

var smbNegotiate, _ = hex.DecodeString("000000850000000000ff534d4272000000001803c800000000000000000000000000002ff3000000006200" +
	"5c02504302044e4554574f524b2050524f4752414d20312e3000024c414e4d414e312e30000257696e646f777320666f7220576f726b67726f75707320332e316100024c4d312e3258303032000244482e3400024e54204c4d20302e31323200")

// smbCheck: SMB negotiate (SMB1 dialects): an SMB2 header back means SMB2+, an SMB1 header means SMBv1 is still on.
func smbCheck(ctx context.Context, host string, port int, d time.Duration) M {
	b := talk(ctx, host, port, d, [][]byte{smbNegotiate}, func(b []byte) bool { return len(b) >= 8 })
	if len(b) < 8 {
		return M{"id": "smb", "smb": false}
	}
	switch b[4] {
	case 0xfe:
		return M{"id": "smb", "smb": true, "dialect": "SMB2+"}
	case 0xff:
		return M{"id": "smb", "smb": true, "dialect": "SMB1"}
	}
	return M{"id": "smb", "smb": false}
}

// rdpCheck: X.224 connection request asking for TLS/CredSSP: the selected protocol says whether NLA is required.
func rdpCheck(ctx context.Context, host string, port int, d time.Duration) M {
	req := []byte{3, 0, 0, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0x0b, 0, 0, 0}
	b := talk(ctx, host, port, d, [][]byte{req}, func(b []byte) bool {
		return len(b) >= 19 || (len(b) >= 4 && len(b) >= int(binary.BigEndian.Uint16(b[2:4])))
	})
	if len(b) < 12 || b[0] != 3 {
		return M{"id": "rdp", "rdp": false}
	}
	typ := b[11]
	names := map[uint32]string{0: "standard RDP security", 1: "TLS", 2: "CredSSP (NLA)", 3: "CredSSP (NLA) with TLS", 8: "RDSTLS"}
	if typ == 2 && len(b) >= 19 {
		sel := binary.LittleEndian.Uint32(b[15:19])
		sec := names[sel]
		if sec == "" {
			sec = fmt.Sprintf("code %d", sel)
		}
		return M{"id": "rdp", "rdp": true, "security": sec, "nla": sel == 2 || sel == 3 || sel == 8}
	}
	if typ == 3 {
		return M{"id": "rdp", "rdp": true, "security": "negotiation failure", "nla": nil}
	}
	return M{"id": "rdp", "rdp": true, "security": "legacy (no negotiation)", "nla": false}
}

// snmpRequest: SNMP v2c GetRequest sysDescr.0 with the factory-default "public" community.
func snmpRequest() []byte {
	comm := []byte("public")
	oid := []byte{0x06, 0x08, 0x2b, 6, 1, 2, 1, 1, 1, 0}
	vb := append(append([]byte{0x30, byte(len(oid) + 2)}, oid...), 5, 0)
	vbl := append([]byte{0x30, byte(len(vb))}, vb...)
	pduB := append([]byte{2, 4, 0, 0, 0, 1, 2, 1, 0, 2, 1, 0}, vbl...)
	pdu := append([]byte{0xa0, byte(len(pduB))}, pduB...)
	body := append(append([]byte{2, 1, 1, 4, byte(len(comm))}, comm...), pdu...)
	return append([]byte{0x30, byte(len(body))}, body...)
}

// udpAsk sends one datagram and waits for any answer.
func udpAsk(ctx context.Context, host string, port int, d time.Duration, msg []byte) []byte {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	c, err := dialer.DialContext(cctx, "udp", hostPort(host, port))
	if err != nil {
		return nil
	}
	defer c.Close()
	dl, _ := cctx.Deadline()
	_ = c.SetDeadline(dl)
	if _, err := c.Write(msg); err != nil {
		return nil
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil || n == 0 {
		return nil
	}
	return buf[:n]
}

var leadingNonAlpha = regexp.MustCompile(`^[^A-Za-z]*`)

func snmpCheck(ctx context.Context, host string, port int, d time.Duration) M {
	m := udpAsk(ctx, host, port, min(d, 5*time.Second), snmpRequest())
	if m == nil {
		return M{"id": "snmp", "snmp": false}
	}
	tail := m[max(0, len(m)-120):]
	return M{"id": "snmp", "snmp": true, "publicCommunity": true, "sysDescr": cut(leadingNonAlpha.ReplaceAllString(safe(tail), ""), 120)}
}

// Control planes: Docker, Kubernetes, etcd, Consul, Vault, Prometheus, Grafana, Jenkins over HTTP(S).
type plane struct {
	product  string
	ports    []int
	path     string
	match    func(body string, h http.Header) bool
	severity string
}

func re(p string) func(string, http.Header) bool {
	r := regexp.MustCompile(p)
	return func(b string, _ http.Header) bool { return r.MatchString(b) }
}

var planes = []plane{
	{"Docker Engine API", []int{2375, 2376}, "/version", re(`"ApiVersion"|"DockerRootDir"`), "critical"},
	{"Kubernetes API server", []int{6443, 8080, 10250}, "/version", re(`"gitVersion"`), "critical"},
	{"etcd", []int{2379, 2380}, "/version", re(`"etcdserver"`), "critical"},
	{"Consul", []int{8500, 8501}, "/v1/agent/self", re(`"Config"|"NodeName"`), "high"},
	{"HashiCorp Vault", []int{8200, 8201}, "/v1/sys/health", re(`"sealed"|"initialized"`), "medium"},
	{"Prometheus", []int{9090}, "/api/v1/status/buildinfo", re(`"status":"success"`), "medium"},
	{"Grafana", []int{3000}, "/api/health", re(`"database"\s*:\s*"ok"`), "medium"},
	{"Jenkins", []int{8080, 50000}, "/api/json", func(b string, h http.Header) bool {
		return h.Get("x-jenkins") != "" || strings.Contains(b, "hudson.model.Hudson")
	}, "critical"},
}

func httpGet(ctx context.Context, method, u string, d time.Duration, limit int64) (*http.Response, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("user-agent", "vall-guard-node")
	res, err := targetClient(d).Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, limit))
	return res, string(b), nil
}

func planeCheck(ctx context.Context, host string, port int, d time.Duration) M {
	for _, p := range planes {
		if !containsInt(p.ports, port) {
			continue
		}
		for _, scheme := range []string{"https", "http"} {
			pace(ctx)
			r, body, err := httpGet(ctx, "GET", urlOf(scheme, host, port, p.path), d, 20_000)
			if err != nil {
				continue
			}
			auth := r.StatusCode == 401 || r.StatusCode == 403
			if !auth && !p.match(body, r.Header) {
				continue
			}
			return M{"id": "controlplane", "controlplane": true, "product": p.product, "status": r.StatusCode, "noAuth": !auth, "severity": p.severity}
		}
	}
	return M{"id": "controlplane", "controlplane": false}
}

var serverHdr = regexp.MustCompile(`(?im)^server:\s*(.+)$`)

// genericCheck (tcp.generic): the banner a service volunteers, else one HTTP request's status line and Server header.
func genericCheck(ctx context.Context, host string, port int, d time.Duration) M {
	b := talk(ctx, host, port, min(d, 2*time.Second), nil, func(b []byte) bool { return hasByte(b, '\n') || len(b) >= 200 })
	if len(b) > 0 {
		return M{"id": "generic", "banner": cut(safe(b), 160)}
	}
	h := talk(ctx, host, port, d, [][]byte{[]byte("HEAD / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: vall-guard-node\r\n\r\n")}, func(b []byte) bool { return bytes.Contains(b, []byte("\r\n\r\n")) })
	t := latin1(h)
	var httpLine any
	if regexp.MustCompile(`^HTTP/\d`).MatchString(t) {
		s := line(h)
		if m := serverHdr.FindStringSubmatch(t); m != nil {
			s += "; server " + cut(strings.TrimSpace(m[1]), 60)
		}
		httpLine = s
	}
	return M{"id": "generic", "http": httpLine, "banner": nil}
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

var sshProto = regexp.MustCompile(`^SSH-([\d.]+)-`)
var smtpGreeting = regexp.MustCompile(`(?m)^220[ -].*\r?\n`)
var smtpDone = regexp.MustCompile(`(?m)^250 .*$`)
var smtpStarttls = regexp.MustCompile(`(?mi)^250[ -]STARTTLS`)

func smtpCheck(ctx context.Context, host string, port int, d time.Duration) M {
	cctx, cancel := context.WithTimeout(ctx, d*2)
	defer cancel()
	var buf []byte
	if c, err := dialer.DialContext(cctx, "tcp", hostPort(host, port)); err == nil {
		dl, _ := cctx.Deadline()
		_ = c.SetDeadline(dl)
		sent := false
		tmp := make([]byte, 4096)
		for {
			n, err := c.Read(tmp)
			buf = append(buf, tmp[:n]...)
			t := latin1(buf)
			if !sent && smtpGreeting.MatchString(t) {
				sent = true
				_, _ = c.Write([]byte("EHLO guard.vall.fyi\r\n"))
			} else if sent {
				lines := splitLines(t)
				if len(lines) > 1 && smtpDone.MatchString(strings.Join(lines[1:], "\n")) {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_, _ = c.Write([]byte("QUIT\r\n"))
		c.Close()
	}
	t := latin1(buf)
	return M{"id": "smtp", "smtp": strings.HasPrefix(t, "220"), "banner": line(buf), "starttls": smtpStarttls.MatchString(t)}
}

// runCheck runs validator id against host:port.
func runCheck(ctx context.Context, id, host string, port int, d time.Duration) M {
	pace(ctx)
	switch id {
	case "tls":
		return tlsCheck(ctx, host, port, d)
	case "redis":
		b := line(talk(ctx, host, port, d, [][]byte{[]byte("PING\r\n")}, func(b []byte) bool { return hasByte(b, '\n') }))
		return M{"id": id, "redis": regexp.MustCompile(`^(\+PONG|-NOAUTH|-ERR)`).MatchString(b), "noAuth": strings.HasPrefix(b, "+PONG"), "reply": b}
	case "memcached":
		b := line(talk(ctx, host, port, d, [][]byte{[]byte("version\r\n")}, func(b []byte) bool { return hasByte(b, '\n') }))
		var v any
		if len(b) > 8 {
			v = cut(b[8:], 32)
		}
		return M{"id": id, "memcached": strings.HasPrefix(b, "VERSION"), "noAuth": strings.HasPrefix(b, "VERSION"), "version": v}
	case "postgres":
		return pgCheck(ctx, host, port, d)
	case "mongodb":
		return mongoCheck(ctx, host, port, d)
	case "elasticsearch":
		r, body, err := httpGet(ctx, "GET", urlOf("http", host, port, "/"), d, 1<<20)
		if err != nil {
			return M{"id": id, "elasticsearch": false}
		}
		var j struct {
			ClusterName string `json:"cluster_name"`
			Version     struct {
				Number string `json:"number"`
			} `json:"version"`
		}
		_ = json.Unmarshal([]byte(body), &j)
		var v any
		if j.Version.Number != "" {
			v = j.Version.Number
		}
		return M{"id": id, "elasticsearch": r.StatusCode == 401 || j.ClusterName != "", "status": r.StatusCode, "noAuth": r.StatusCode == 200 && j.ClusterName != "", "version": v}
	case "ssh":
		b := line(talk(ctx, host, port, d, nil, func(b []byte) bool { return hasByte(b, '\n') }))
		var p any
		if m := sshProto.FindStringSubmatch(b); m != nil {
			p = m[1]
		}
		return M{"id": id, "ssh": strings.HasPrefix(b, "SSH-"), "banner": b, "protocol": p}
	case "smtp":
		return smtpCheck(ctx, host, port, d)
	case "mysql":
		return mysqlCheck(ctx, host, port, d)
	case "ftp":
		return ftpCheck(ctx, host, port, d)
	case "mqtt":
		return mqttCheck(ctx, host, port, d)
	case "amqp":
		return amqpCheck(ctx, host, port, d)
	case "ldap":
		return ldapCheck(ctx, host, port, d)
	case "smb":
		return smbCheck(ctx, host, port, d)
	case "rdp":
		return rdpCheck(ctx, host, port, d)
	case "snmp":
		return snmpCheck(ctx, host, port, d)
	case "controlplane":
		return planeCheck(ctx, host, port, d)
	case "generic":
		return genericCheck(ctx, host, port, d)
	}
	return nil
}
