package main

// nmap: argv only (no shell), the target re-validated, never a flag from user text.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"html"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type NmapSpec struct {
	TCP              string  `json:"tcp"`
	UDP              []int   `json:"udp"`
	SV               bool    `json:"sV"`
	VersionIntensity *int    `json:"versionIntensity"`
	Timing           int     `json:"timing"`
	TLSGrade         bool    `json:"tlsGrade"`
	IPv6             bool    `json:"ipv6"`
	DeadlineMs       float64 `json:"deadlineMs"`
}

// Svc is nmap's view of a port.
type Svc struct {
	Proto       string   `json:"proto"`
	Port        int      `json:"port"`
	State       string   `json:"state"`
	Name        *string  `json:"name"`
	Product     *string  `json:"product"`
	Version     *string  `json:"version"`
	Extrainfo   *string  `json:"extrainfo"`
	Tunnel      *string  `json:"tunnel"`
	CPE         []string `json:"cpe"`
	TLSLeast    *string  `json:"tlsLeast"`
	TLSVersions []string `json:"tlsVersions"`
}

var portSpecRe = regexp.MustCompile(`^(\d{1,5}(-\d{1,5})?)(,\d{1,5}(-\d{1,5})?)*$`)

func nmapArgs(host string, n NmapSpec, raw bool, scripts []string) ([]string, error) {
	if !isHost(host) {
		return nil, errors.New("refusing an unsafe target")
	}
	tcp := ""
	if portSpecRe.MatchString(n.TCP) {
		tcp = n.TCP
	}
	var udp []string
	if raw {
		for _, p := range n.UDP {
			if okPort(p) && len(udp) < 100 {
				udp = append(udp, strconv.Itoa(p))
			}
		}
	}
	if tcp == "" && len(udp) == 0 {
		return nil, errors.New("no ports to scan")
	}
	a := []string{"-oX", "-", "-n", "-Pn", "--max-retries", "2"}
	if raw {
		if !isRoot {
			a = append(a, "--privileged")
		}
		a = append(a, "-sS")
	} else {
		a = append(a, "--unprivileged", "-sT")
	}
	if len(udp) > 0 {
		a = append(a, "-sU")
		spec := "U:" + strings.Join(udp, ",")
		if tcp != "" {
			spec = "T:" + tcp + "," + spec
		}
		a = append(a, "-p", spec)
	} else {
		a = append(a, "-p", tcp)
	}
	if n.SV {
		vi := 5
		if n.VersionIntensity != nil {
			vi = min(9, max(0, *n.VersionIntensity))
		}
		a = append(a, "-sV", "--version-intensity", strconv.Itoa(vi))
	}
	timing := n.Timing
	if timing == 0 {
		timing = 4
	}
	a = append(a, "-T"+strconv.Itoa(min(4, max(2, timing))))
	count := len(strings.Split(tcp, ","))
	if tcp == "1-65535" {
		count = 65535
	}
	if rps := limits().RPS; rps > 0 {
		a = append(a, "--max-rate", strconv.Itoa(max(rps*10, (count+119)/120)))
	}
	dl := n.DeadlineMs
	if dl == 0 {
		dl = 600_000
	}
	a = append(a, "--host-timeout", strconv.Itoa(max(60, int(dl/1000+0.5)-30))+"s")
	if len(scripts) > 0 {
		a = append(a, "--script", strings.Join(scripts, ","))
	}
	if n.IPv6 || isIPv6(host) {
		a = append(a, "-6")
	}
	return append(a, "--open", "--", host), nil
}

var (
	xmlPort    = regexp.MustCompile(`<port protocol="(tcp|udp)" portid="(\d+)">([\s\S]*?)</port>`)
	xmlService = regexp.MustCompile(`<service ([^>]*?)/?>`)
	xmlState   = regexp.MustCompile(`<state state="([^"]+)"`)
	xmlCPE     = regexp.MustCompile(`<cpe>([^<]+)</cpe>`)
	xmlLeast   = regexp.MustCompile(`<elem key="least strength">([A-F])</elem>`)
	xmlTLSVer  = regexp.MustCompile(`<table key="(SSLv[23]|TLSv1(?:\.[0-3])?)">`)
	attrRes    = func() map[string]*regexp.Regexp {
		m := map[string]*regexp.Regexp{}
		for _, k := range []string{"name", "product", "version", "extrainfo", "tunnel"} {
			m[k] = regexp.MustCompile(`\b` + k + `="([^"]*)"`)
		}
		return m
	}()
)

func unx(s string) *string {
	v := cut(html.UnescapeString(s), 120)
	return &v
}

// parseNmapXML: nmap -oX → services (no XML library: the format is regular and only these elements are read).
func parseNmapXML(xml string) []Svc {
	out := []Svc{}
	for _, m := range xmlPort.FindAllStringSubmatch(xml, -1) {
		body := m[3]
		svc := ""
		if s := xmlService.FindStringSubmatch(body); s != nil {
			svc = s[1]
		}
		attr := func(k string) *string {
			if v := attrRes[k].FindStringSubmatch(svc); v != nil {
				return unx(v[1])
			}
			return nil
		}
		port, _ := strconv.Atoi(m[2])
		state := "unknown"
		if s := xmlState.FindStringSubmatch(body); s != nil {
			state = s[1]
		}
		cpe := []string{}
		for _, c := range xmlCPE.FindAllStringSubmatch(body, 5) {
			cpe = append(cpe, c[1])
		}
		var least *string
		if l := xmlLeast.FindStringSubmatch(body); l != nil {
			least = &l[1]
		}
		vers := []string{}
		for _, v := range xmlTLSVer.FindAllStringSubmatch(body, -1) {
			vers = append(vers, v[1])
		}
		out = append(out, Svc{Proto: m[1], Port: port, State: state, Name: attr("name"), Product: attr("product"), Version: attr("version"),
			Extrainfo: attr("extrainfo"), Tunnel: attr("tunnel"), CPE: cpe, TLSLeast: least, TLSVersions: vers})
	}
	return out
}

type nmapRun struct {
	xml     string
	ms      int64
	skipped bool
	err     any
}

var skippedRe = regexp.MustCompile(`Skipping host .* due to host timeout`)

func runNmap(ctx context.Context, args []string, deadline time.Duration) (r nmapRun) {
	nmapSlot(func() {
		t0 := time.Now()
		cctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		cmd := exec.CommandContext(cctx, nmapPath, args...)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		x := out.String()
		if len(x) > maxXML {
			x = x[:maxXML]
		}
		r = nmapRun{xml: x, ms: time.Since(t0).Milliseconds(), skipped: skippedRe.MatchString(errb.String())}
		if err != nil && !strings.Contains(x, "<nmaprun") {
			lines := strings.Split(strings.TrimSpace(errb.String()), "\n")
			msg := lines[len(lines)-1]
			if msg == "" {
				msg = err.Error()
			}
			r.err = cut(msg, 200)
		}
	})
	return r
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
