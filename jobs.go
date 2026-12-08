package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPorts      = 64
	parallel      = 8
	sweepParallel = 64
	maxSweep      = 1200
	maxHosts      = 256
	maxXML        = 2_000_000
)

// Job is what Guard sends; unknown fields are ignored.
type Job struct {
	ID            string            `json:"id"`
	Host          string            `json:"host"`
	URL           *string           `json:"url"`
	Ports         []int             `json:"ports"`
	TimeoutMs     float64           `json:"timeoutMs"`
	Checks        map[string]string `json:"checks"`
	ServiceChecks map[string]string `json:"serviceChecks"`
	Discover      []int             `json:"discover"`
	Sweep         *struct {
		Hosts []string `json:"hosts"`
		Ports []int    `json:"ports"`
	} `json:"sweep"`
	Nmap          *NmapSpec   `json:"nmap"`
	Validators    bool        `json:"validators"`
	Assertions    []Assertion `json:"assertions"`
	DNS           *DNSJob     `json:"dns"`
	FallbackPorts []int       `json:"fallbackPorts"`
}

var hostRe = regexp.MustCompile(`^(?i)[a-z0-9.-]{1,253}$`)

func isHost(h string) bool {
	return h != "" && !strings.HasPrefix(h, "-") && (net.ParseIP(h) != nil || hostRe.MatchString(h))
}

var v4Re = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)

func okPort(p int) bool { return p > 0 && p < 65536 }

func clampMs(v float64, def, lo, hi int) time.Duration {
	n := int(v)
	if n == 0 {
		n = def
	}
	return time.Duration(min(max(n, lo), hi)) * time.Millisecond
}

// ---- custom assertions: the operator's expectation, the node reports the delta ----

type Assertion struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Protocol string         `json:"protocol"`
	Port     *int           `json:"port"`
	Method   string         `json:"method"`
	Path     string         `json:"path"`
	Expect   map[string]any `json:"expect"`
}

func strList(v any) []string {
	xs, _ := v.([]any)
	var out []string
	for _, x := range xs {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func runAssertion(ctx context.Context, a Assertion, host string, d time.Duration) M {
	pace(ctx)
	fails := []string{}
	observed := M{}
	e := a.Expect
	if e == nil {
		e = M{}
	}
	maxLat, _ := e["maxLatencyMs"].(float64)
	if a.Protocol == "tcp" {
		port := 0
		if a.Port != nil {
			port = *a.Port
		}
		r := probe(ctx, host, port, d, true)
		observed["reachable"], observed["latencyMs"] = r.Open, r.LatencyMs
		if want, ok := e["reachable"].(bool); ok && want != r.Open {
			fails = append(fails, fmt.Sprintf("expected TCP %d %s, it was %s", port, map[bool]string{true: "reachable", false: "unreachable"}[want], map[bool]string{true: "reachable", false: "unreachable"}[r.Open]))
		}
		if maxLat > 0 && r.Open && r.LatencyMs != nil && float64(*r.LatencyMs) > maxLat {
			fails = append(fails, fmt.Sprintf("connect took %d ms, over %v ms", *r.LatencyMs, maxLat))
		}
		return M{"id": a.ID, "passed": len(fails) == 0, "failures": fails, "observed": observed}
	}
	port := 80
	if a.Protocol == "https" {
		port = 443
	}
	if a.Port != nil {
		port = *a.Port
	}
	path := a.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := urlOf(a.Protocol, host, port, path)
	method := "GET"
	if a.Method == "HEAD" {
		method = "HEAD"
	}
	t0 := time.Now()
	r, body, err := httpGet(ctx, method, u, d, 256*1024)
	if err != nil {
		msg := cut(err.Error(), 120)
		observed["url"], observed["reachable"], observed["error"] = u, false, msg
		if want, ok := e["reachable"].(bool); !ok || want {
			fails = append(fails, "request failed: "+msg)
		}
	} else {
		lat := time.Since(t0).Milliseconds()
		observed["url"], observed["status"], observed["latencyMs"], observed["reachable"] = u, r.StatusCode, lat, true
		if want, ok := e["reachable"].(bool); ok && !want {
			fails = append(fails, fmt.Sprintf("expected %s unreachable, it answered %d", u, r.StatusCode))
		}
		if sts, ok := e["status"].([]any); ok {
			match, txt := false, []string{}
			for _, s := range sts {
				if f, ok := s.(float64); ok {
					txt = append(txt, strconv.Itoa(int(f)))
					match = match || int(f) == r.StatusCode
				}
			}
			if !match {
				fails = append(fails, fmt.Sprintf("expected status %s, got %d", strings.Join(txt, "/"), r.StatusCode))
			}
		}
		if maxLat > 0 && float64(lat) > maxLat {
			fails = append(fails, fmt.Sprintf("took %d ms, over %v ms", lat, maxLat))
		}
		for _, n := range strList(e["bodyContains"]) {
			if !strings.Contains(body, n) {
				fails = append(fails, fmt.Sprintf("body doesn't contain %q", n))
			}
		}
		for _, n := range strList(e["bodyNotContains"]) {
			if strings.Contains(body, n) {
				fails = append(fails, fmt.Sprintf("body contains %q", n))
			}
		}
		for _, h := range strList(e["headersExist"]) {
			if r.Header.Get(h) == "" {
				fails = append(fails, "header "+h+" missing")
			}
		}
		for _, h := range strList(e["headersAbsent"]) {
			if r.Header.Get(h) != "" {
				fails = append(fails, "header "+h+" present")
			}
		}
	}
	for i := range fails {
		fails[i] = cut(fails[i], 200)
	}
	return M{"id": a.ID, "passed": len(fails) == 0, "failures": fails, "observed": observed}
}

// ---- domain discovery: Certificate Transparency (crt.sh) plus common names, resolved from where the node sits ----

type DNSJob struct {
	Domain string   `json:"domain"`
	Words  []string `json:"words"`
	CT     *bool    `json:"ct"`
}

var (
	ctSkip   = regexp.MustCompile(`(?i)\.(test|example|invalid|localhost|local|internal|lan|home|corp)$`)
	domainRe = regexp.MustCompile(`^[a-z0-9.-]{3,253}$`)
	nameRe   = regexp.MustCompile(`^[a-z0-9.-]+$`)
	wordRe   = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
)

// ctFetch asks crt.sh for names under domain (it is public data; the node's own network fetches it, through a proxy if set).
var ctBase = "https://crt.sh"

func discoverDomain(ctx context.Context, d DNSJob) M {
	domain := strings.ToLower(d.Domain)
	if !domainRe.MatchString(domain) || !strings.Contains(domain, ".") {
		return M{"error": "refused a malformed domain"}
	}
	type entry struct{ name, source string }
	names := []entry{{domain, "apex"}}
	seen := map[string]bool{domain: true}
	add := func(n, src string) {
		if !seen[n] && len(names) < 500 {
			seen[n] = true
			names = append(names, entry{n, src})
		}
	}
	var ctErr any
	if (d.CT == nil || *d.CT) && !ctSkip.MatchString(domain) {
		cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		req, _ := http.NewRequestWithContext(cctx, "GET", ctBase+"/?q="+url.QueryEscape("%."+domain)+"&output=json", nil)
		req.Header.Set("user-agent", "vall-guard-node")
		res, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}).Do(req)
		if err != nil {
			ctErr = cut(err.Error(), 80)
		} else {
			if res.StatusCode != 200 {
				ctErr = fmt.Sprintf("crt.sh answered %d", res.StatusCode)
			} else {
				var j []struct {
					NameValue string `json:"name_value"`
				}
				_ = json.NewDecoder(io.LimitReader(res.Body, 50<<20)).Decode(&j)
				if len(j) > 5000 {
					j = j[:5000]
				}
				for _, x := range j {
					for _, n := range strings.Fields(strings.ToLower(x.NameValue)) {
						v := strings.TrimPrefix(n, "*.")
						if (v == domain || strings.HasSuffix(v, "."+domain)) && nameRe.MatchString(v) {
							add(v, "ct")
						}
					}
				}
			}
			res.Body.Close()
		}
		cancel()
	}
	words := d.Words
	if len(words) > 200 {
		words = words[:200]
	}
	for _, w := range words {
		if wordRe.MatchString(w) {
			add(w+"."+domain, "dns")
		}
	}
	out := make([]M, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i, e := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pace(ctx)
			lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			addrs, _ := net.DefaultResolver.LookupHost(lctx, e.name)
			uniq := []string{}
			for _, a := range addrs {
				if !slices.Contains(uniq, a) && len(uniq) < 8 {
					uniq = append(uniq, a)
				}
			}
			out[i] = M{"name": e.name, "addrs": uniq, "source": e.source}
		}()
	}
	wg.Wait()
	found := []M{}
	for _, x := range out {
		if len(x["addrs"].([]string)) > 0 {
			found = append(found, x)
		}
	}
	return M{"names": found, "ctError": ctErr}
}

// sweepAll: connect to many (host, port) pairs, sweepParallel at a time, without waiting for banners.
func sweepAll(ctx context.Context, pairs [][2]any, d time.Duration) []Result {
	out := make([]Result, len(pairs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, sweepParallel)
	for i, p := range pairs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = probe(ctx, p[0].(string), p[1].(int), d, true)
		}()
	}
	wg.Wait()
	return out
}

func extraPorts(list, have []int) []int {
	var out []int
	for _, p := range list {
		if okPort(p) && !slices.Contains(have, p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) > maxSweep {
		out = out[:maxSweep]
	}
	return out
}

func openOnly(rs []Result) []Result {
	out := []Result{}
	for _, r := range rs {
		if r.Open {
			out = append(out, r)
		}
	}
	return out
}

type UDPResult struct {
	Port    int            `json:"port"`
	State   string         `json:"state"`
	Service *Svc           `json:"service,omitempty"`
	Check   map[string]any `json:"check,omitempty"`
}

// runJob runs one job and returns the result message's fields (without type and jobId).
func runJob(ctx context.Context, job Job) M {
	if job.DNS != nil {
		return discoverDomain(ctx, *job.DNS)
	}
	if job.Sweep != nil { // a range: which hosts answer, and on which ports
		hosts, ports := job.Sweep.Hosts, job.Sweep.Ports
		if len(hosts) > maxHosts || len(ports) > maxPorts || !all(hosts, v4Re.MatchString) {
			return M{"error": "refused a malformed sweep"}
		}
		d := clampMs(job.TimeoutMs, 1000, 300, 3000)
		var pairs [][2]any
		for _, h := range hosts {
			for _, p := range ports {
				if okPort(p) {
					pairs = append(pairs, [2]any{h, p})
				}
			}
		}
		seen := sweepAll(ctx, pairs, d)
		out := []M{}
		for _, ip := range hosts {
			alive, open := false, []int{}
			for _, r := range seen {
				if r.host == ip {
					alive = alive || r.Open || r.refused
					if r.Open {
						open = append(open, r.Port)
					}
				}
			}
			if alive {
				out = append(out, M{"ip": ip, "alive": true, "open": open})
			}
		}
		return M{"hosts": out}
	}
	if !isHost(job.Host) || len(job.Ports) > maxPorts {
		return M{"error": fmt.Sprintf("refused a malformed job (host %s, %d ports)", cut(job.Host, 60), len(job.Ports))}
	}
	timeout := clampMs(job.TimeoutMs, 3000, 500, 10_000)
	var ports []int
	for _, p := range job.Ports {
		if okPort(p) {
			ports = append(ports, p)
		}
	}
	results := make([]Result, len(ports))
	parallelDo(len(ports), parallel, func(i int) { results[i] = probe(ctx, job.Host, ports[i], timeout, false) })
	if job.URL != nil && *job.URL != "" { // one HTTP request to the URL itself, recorded on its port
		if u, err := url.Parse(*job.URL); err == nil {
			p, _ := strconv.Atoi(u.Port())
			if p == 0 {
				p = map[bool]int{true: 443, false: 80}[u.Scheme == "https"]
			}
			for i := range results {
				if results[i].Port == p && results[i].Open {
					if r, _, err := httpGet(ctx, "GET", *job.URL, timeout*2, 64*1024); err == nil {
						results[i].Detail = strings.TrimSpace(fmt.Sprintf("HTTP %d %s", r.StatusCode, http.StatusText(r.StatusCode)))
					} else {
						results[i].Detail = "connected, HTTP failed: " + cut(err.Error(), 100)
					}
				}
			}
		}
	}
	out := M{}
	var discovered []Result
	var udp []UDPResult
	hasDiscovered, hasUDP := false, false
	if n := job.Nmap; n != nil { // deep scan: nmap with versions, or a connect sweep of the fallback ports without nmap
		deadline := clampMs(n.DeadlineMs, 600_000, 60_000, 55*60_000)
		hasDiscovered, hasUDP = true, true
		if nmapPath != "" {
			args, err := nmapArgs(job.Host, *n, caps.Raw, nil)
			if err != nil {
				return M{"error": err.Error()}
			}
			r := runNmap(ctx, args, deadline)
			out["xml"] = r.xml
			svcs := parseNmapXML(r.xml)
			mode := "connect"
			if caps.Raw {
				mode = "syn"
			}
			scan := M{"engine": "nmap", "nmap": caps.Nmap, "mode": mode, "ms": r.ms, "error": r.err}
			if r.skipped {
				scan["timedOut"] = true
			}
			if len(n.UDP) > 0 && !caps.UDP {
				scan["udpSkipped"] = "UDP needs raw sockets (docker run --cap-add NET_RAW, or guard-node install --raw); TCP was scanned normally"
			}
			out["scan"] = scan
			for _, s := range svcs {
				if s.Proto == "tcp" && s.State == "open" {
					idx := slices.IndexFunc(results, func(x Result) bool { return x.Port == s.Port })
					if idx >= 0 {
						results[idx].Service = &s
					} else if len(discovered) < maxSweep {
						det := strings.TrimSpace(strings.Join(nonEmpty(deref(s.Product), deref(s.Version), deref(s.Extrainfo)), " "))
						if det == "" {
							det = deref(s.Name)
						}
						if det == "" {
							det = "open"
						}
						discovered = append(discovered, Result{Port: s.Port, Open: true, Detail: det, Service: &s})
					}
				}
				if s.Proto == "udp" && (s.State == "open" || (s.State == "open|filtered" && s.Port == 161)) {
					udp = append(udp, UDPResult{Port: s.Port, State: s.State, Service: &s})
				}
			}
			// TLS grade: nmap ssl-enum-ciphers on the TLS ports (the weakest cipher's grade wins).
			if n.TLSGrade {
				var tlsPorts []string
				for _, x := range append(slices.Clone(results), discovered...) {
					if x.Open && (job.Checks[strconv.Itoa(x.Port)] == "tls" || (x.Service != nil && (deref(x.Service.Tunnel) == "ssl" || regexp.MustCompile(`https|ssl`).MatchString(deref(x.Service.Name))))) && len(tlsPorts) < 16 {
						tlsPorts = append(tlsPorts, strconv.Itoa(x.Port))
					}
				}
				if len(tlsPorts) > 0 {
					if args, err := nmapArgs(job.Host, NmapSpec{TCP: strings.Join(tlsPorts, ","), Timing: 4, DeadlineMs: 120_000, IPv6: n.IPv6}, caps.Raw, []string{"ssl-enum-ciphers"}); err == nil {
						g := runNmap(ctx, args, 150*time.Second)
						for _, s := range parseNmapXML(g.xml) {
							for _, list := range [][]Result{results, discovered} {
								for i := range list {
									if list[i].Port == s.Port {
										base := s
										if list[i].Service != nil {
											base = *list[i].Service
										}
										base.TLSLeast, base.TLSVersions = s.TLSLeast, s.TLSVersions
										list[i].Service = &base
									}
								}
							}
						}
					}
				}
			}
		} else {
			extra := extraPorts(job.FallbackPorts, ports)
			pairs := make([][2]any, len(extra))
			for i, p := range extra {
				pairs[i] = [2]any{job.Host, p}
			}
			discovered = openOnly(sweepAll(ctx, pairs, min(timeout, time.Second)))
			for _, p := range n.UDP {
				if _, ok := udpProbes[p]; (ok || p == 161) && udpProbe(ctx, job.Host, p, timeout) {
					udp = append(udp, UDPResult{Port: p, State: "open"})
				}
			}
			out["scan"] = M{"engine": "connect", "mode": "connect", "note": fmt.Sprintf("nmap isn't installed: swept %d common ports with TCP connects, no versions. Install nmap (or use the guard-node image) for versions.", len(extra))}
		}
	} else if job.Discover != nil { // light discovery: the profile's other ports, quickly; only open ones are reported
		hasDiscovered = true
		extra := extraPorts(job.Discover, ports)
		pairs := make([][2]any, len(extra))
		for i, p := range extra {
			pairs[i] = [2]any{job.Host, p}
		}
		discovered = openOnly(sweepAll(ctx, pairs, min(timeout, time.Second)))
	}
	pick := func(r *Result) string {
		if id, ok := job.Checks[strconv.Itoa(r.Port)]; ok {
			return id
		}
		if r.Service != nil && deref(r.Service.Name) != "" {
			if id, ok := job.ServiceChecks[deref(r.Service.Name)]; ok {
				return id
			}
			if deref(r.Service.Tunnel) == "ssl" {
				return "tls"
			}
		}
		if job.Validators && job.Nmap != nil {
			return "generic"
		}
		return ""
	}
	var todo []*Result
	for _, list := range [][]Result{results, discovered} {
		for i := range list {
			if id := pick(&list[i]); list[i].Open && id != "" && id != "snmp" && len(todo) < 96 {
				todo = append(todo, &list[i])
			}
		}
	}
	parallelDo(len(todo), parallel, func(i int) {
		r := todo[i]
		if c := runCheck(ctx, pick(r), job.Host, r.Port, timeout); c != nil {
			r.Check = c
		}
	})
	for i := range udp {
		if udp[i].Port == 161 {
			udp[i].Check = snmpCheck(ctx, job.Host, 161, timeout)
		}
	}
	out["results"] = results
	if hasDiscovered {
		if discovered == nil {
			discovered = []Result{}
		}
		out["discovered"] = discovered
	}
	if hasUDP {
		if udp == nil {
			udp = []UDPResult{}
		}
		out["udp"] = udp
	}
	if job.Assertions != nil {
		as := job.Assertions
		if len(as) > 20 {
			as = as[:20]
		}
		res := make([]M, len(as))
		parallelDo(len(as), len(as), func(i int) { res[i] = runAssertion(ctx, as[i], job.Host, max(timeout, 5*time.Second)) })
		out["assertions"] = res
	}
	return out
}

func parallelDo(n, width int, fn func(int)) {
	if n == 0 {
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(1, width))
	for i := range n {
		wg.Add(1)
		sem <- struct{}{}
		go func() { defer wg.Done(); defer func() { <-sem }(); fn(i) }()
	}
	wg.Wait()
}

func all[T any](xs []T, f func(T) bool) bool {
	for _, x := range xs {
		if !f(x) {
			return false
		}
	}
	return true
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nonEmpty(xs ...string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// Without raw sockets nmap can't scan UDP: the few UDP services that answer a well-formed request are probed directly.
var udpProbes = map[int][]byte{
	53:  mustHex("1d2a01000001000000000000076578616d706c6503636f6d0000010001"), // A? example.com (answers or refuses: either way a DNS server)
	123: append([]byte{0x1b}, make([]byte, 47)...),                          // NTP v3 client request
}

func udpProbe(ctx context.Context, host string, port int, d time.Duration) bool {
	if port == 161 {
		return snmpCheck(ctx, host, port, d)["snmp"] == true
	}
	msg, ok := udpProbes[port]
	return ok && udpAsk(ctx, host, port, min(d, 3*time.Second), msg) != nil
}

var _ = sort.Ints
