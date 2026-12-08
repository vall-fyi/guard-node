package main

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Caps is what the node reports in its hello: nmap's version (empty: not installed) and whether nmap may use raw sockets
// (SYN and UDP scans). Guard shows it on the node's page and builds deep-scan jobs knowing it.
type Caps struct {
	Nmap string `json:"nmap"`
	Raw  bool   `json:"raw"`
	UDP  bool   `json:"udp"`
}

var (
	caps     Caps
	nmapPath string
	isRoot   bool
)

// detectCaps: nmap on PATH (or next to the binary), and raw sockets: root, CAP_NET_RAW in the process's effective set
// (docker --cap-add NET_RAW, systemd AmbientCapabilities), or an nmap binary with file capabilities (setcap).
// The container image runs as a non-root user and ships two nmaps: plain `nmap` and `nmap-raw` (the same binary with
// cap_net_raw+eip). The kernel refuses to exec a file-capability binary whose capability isn't in the bounding set
// (docker --cap-drop ALL), so nmap-raw is used only when CAP_NET_RAW is in CapBnd.
func detectCaps() {
	nmapPath, _ = exec.LookPath("nmap")
	isRoot = runtime.GOOS != "windows" && os.Geteuid() == 0
	caps = Caps{}
	if runtime.GOOS == "linux" && !isRoot && capNetRaw("CapBnd") {
		if p, err := exec.LookPath("nmap-raw"); err == nil && fileCapNetRaw(p) {
			nmapPath = p
		}
	}
	if nmapPath == "" {
		return
	}
	out, _ := exec.Command(nmapPath, "--version").Output()
	if m := regexp.MustCompile(`Nmap version ([\d.]+)`).FindSubmatch(out); m != nil {
		caps.Nmap = string(m[1])
	} else {
		caps.Nmap = "?"
	}
	raw := false
	switch runtime.GOOS {
	case "linux":
		raw = capNetRaw("CapEff") || fileCapNetRaw(nmapPath)
	case "windows":
		raw = true // nmap on Windows uses Npcap for SYN scans; it falls back by itself when Npcap is missing
	default:
		raw = isRoot
	}
	caps.Raw, caps.UDP = raw, raw
}

// capNetRaw: bit 13 (CAP_NET_RAW) of a capability set (CapEff, CapBnd) in /proc/self/status.
func capNetRaw(set string) bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	m := regexp.MustCompile(set + `:\s*([0-9a-f]+)`).FindSubmatch(b)
	if m == nil {
		return false
	}
	v, err := strconv.ParseUint(string(m[1]), 16, 64)
	return err == nil && v&(1<<13) != 0
}

// Limits Guard sends (Scanners → node → Limits): parallel jobs, nmap processes, requests per second for validators.
type Limits struct {
	Jobs int `json:"jobs"`
	Nmap int `json:"nmap"`
	RPS  int `json:"rps"`
}

var (
	limMu sync.Mutex
	lim   = Limits{Jobs: 2, Nmap: 1, RPS: 0}
)

func limits() Limits { limMu.Lock(); defer limMu.Unlock(); return lim }

func setLimits(m map[string]any) {
	limMu.Lock()
	defer limMu.Unlock()
	for k, p := range map[string]*int{"jobs": &lim.Jobs, "nmap": &lim.Nmap, "rps": &lim.RPS} {
		if f, ok := m[k].(float64); ok && f >= 0 && f == float64(int(f)) {
			*p = int(f)
		}
	}
}

// pace: requests per second for validators and assertions (0 = no cap).
var (
	paceMu sync.Mutex
	nextAt time.Time
)

func pace(ctx context.Context) {
	rps := limits().RPS
	if rps <= 0 {
		return
	}
	paceMu.Lock()
	now := time.Now()
	at := nextAt
	if at.Before(now) {
		at = now
	}
	nextAt = at.Add(time.Second / time.Duration(rps))
	paceMu.Unlock()
	if d := time.Until(at); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
}

// nmapSlots: a counting semaphore whose size follows the nmap limit.
var (
	slotMu   sync.Mutex
	slotCond = sync.NewCond(&slotMu)
	slotUsed int
)

func nmapSlot(fn func()) {
	slotMu.Lock()
	for slotUsed >= max(1, limits().Nmap) {
		slotCond.Wait()
	}
	slotUsed++
	slotMu.Unlock()
	defer func() { slotMu.Lock(); slotUsed--; slotMu.Unlock(); slotCond.Broadcast() }()
	fn()
}

var printable = regexp.MustCompile(`[^\x20-\x7e\n\r\t]`)
var spaces = regexp.MustCompile(`\s+`)

// safe: ASCII-safe, length-capped banner.
func safe(b []byte) string {
	s := printable.ReplaceAllString(latin1(b), ".")
	s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
	return cut(s, 200)
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
