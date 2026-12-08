package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Result is one port check. JSON names match what Guard ingests.
type Result struct {
	Port      int            `json:"port"`
	Open      bool           `json:"open"`
	LatencyMs *int           `json:"latencyMs"`
	Detail    string         `json:"detail"`
	Check     map[string]any `json:"check,omitempty"`
	Service   *Svc           `json:"service,omitempty"`
	refused   bool
	host      string
}

func hostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

// errCode names a connect error the way Guard's history shows it (ECONNREFUSED, EHOSTUNREACH…).
func errCode(err error) string {
	var errno syscall.Errno
	switch {
	case errors.As(err, &errno):
		switch errno {
		case syscall.ECONNREFUSED:
			return "ECONNREFUSED"
		case syscall.EHOSTUNREACH:
			return "EHOSTUNREACH"
		case syscall.ENETUNREACH:
			return "ENETUNREACH"
		case syscall.ECONNRESET:
			return "ECONNRESET"
		}
		return strings.ToUpper(errno.Error())
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "ETIMEDOUT"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "ENOTFOUND"
	}
	if strings.Contains(err.Error(), "refused") { // Windows: "No connection could be made because the target machine actively refused it"
		return "ECONNREFUSED"
	}
	return cut(err.Error(), 100)
}

var dialer = &net.Dialer{}

// probe: TCP connect with a deadline; when open, wait briefly for a banner the service volunteers. quick (discovery
// sweeps): no banner wait; refused tells a live host (it answered with a reset) from silence.
func probe(ctx context.Context, host string, port int, timeout time.Duration, quick bool) Result {
	t0 := time.Now()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := dialer.DialContext(cctx, "tcp", hostPort(host, port))
	r := Result{Port: port, host: host}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
			r.Detail = fmt.Sprintf("no answer within %d ms (filtered?)", timeout.Milliseconds())
		} else {
			r.Detail = errCode(err)
		}
		r.refused = strings.Contains(strings.ToUpper(r.Detail), "REFUSED")
		return r
	}
	defer c.Close()
	ms := int(time.Since(t0).Round(time.Millisecond).Milliseconds())
	r.Open, r.LatencyMs, r.Detail = true, &ms, "connected"
	if quick {
		return r
	}
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	buf := make([]byte, 0, 256)
	tmp := make([]byte, 256)
	for len(buf) < 200 {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	if len(buf) > 0 {
		r.Detail = "banner: " + safe(buf)
	}
	return r
}

// talk: connect, send `send` (if any), collect what comes back until enough says so, the peer closes, or the deadline.
func talk(ctx context.Context, host string, port int, d time.Duration, send [][]byte, enough func([]byte) bool) []byte {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	c, err := dialer.DialContext(cctx, "tcp", hostPort(host, port))
	if err != nil {
		return nil
	}
	defer c.Close()
	dl, _ := cctx.Deadline()
	_ = c.SetDeadline(dl)
	for _, x := range send {
		if _, err := c.Write(x); err != nil {
			return nil
		}
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if n > 0 && enough(buf) {
			return buf
		}
		if err != nil || len(buf) > 1<<20 {
			return buf
		}
	}
}

// dialogue: a line-based exchange (FTP). After each complete reply ("NNN text"; multi-line ones end with "NNN "), step
// says what to send next (empty: stop). Returns each reply's code and first line.
func dialogue(ctx context.Context, host string, port int, d time.Duration, step func([]string) string) []string {
	cctx, cancel := context.WithTimeout(ctx, d*3)
	defer cancel()
	c, err := dialer.DialContext(cctx, "tcp", hostPort(host, port))
	var replies []string
	if err != nil {
		return replies
	}
	defer c.Close()
	dl, _ := cctx.Deadline()
	_ = c.SetDeadline(dl)
	defer c.Write([]byte("QUIT\r\n"))
	buf := ""
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf += latin1(tmp[:n])
		for {
			lines := splitLines(buf)
			end := -1
			for i, l := range lines {
				if len(l) >= 3 && isDigits(l[:3]) && (len(l) == 3 || l[3] == ' ') && (i < len(lines)-1) {
					end = i
					break
				}
			}
			if end < 0 {
				break
			}
			first := ""
			if len(lines[0]) > 4 {
				first = lines[0][4:]
			}
			replies = append(replies, cut(regexpNonPrint.ReplaceAllString(lines[end][:3]+" "+first, "."), 120))
			buf = strings.Join(lines[end+1:], "\n")
			next := step(replies)
			if next == "" {
				return replies
			}
			if _, err := c.Write([]byte(next)); err != nil {
				return replies
			}
		}
		if err != nil {
			return replies
		}
	}
}

func splitLines(s string) []string { return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") }

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// line: the first line, printable, capped.
func line(b []byte) string {
	s := latin1(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return cut(regexpNonPrint.ReplaceAllString(s, "."), 120)
}

var regexpNonPrint = regexp.MustCompile(`[^\x20-\x7e]`)

func hasByte(b []byte, c byte) bool { return bytes.IndexByte(b, c) >= 0 }

