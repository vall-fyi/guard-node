// Guard scanner node. Dials out to Guard (a WebSocket, or HTTPS long polling where WebSockets are blocked), runs the
// scans it's sent and reports back. It only checks the hosts and ports in its jobs, which Guard builds from the targets
// your organization added. No inbound port is needed. One static binary; with nmap on PATH deep scans use it (SYN and UDP
// scans when the node has raw-socket permission, TCP connect scans otherwise); without nmap, plain TCP connects.
//
// Env: GUARD_ENROLL_TOKEN (one-time token from Guard → Scanners → Enroll; the node keeps the credential it gets in
// GUARD_STATE_DIR, default /var/lib/guard-node) or VALL_GUARD_API_KEY (a Node key: an API key with guard:node),
// GUARD_URL (default https://guard.vall.fyi), GUARD_NODE_NAME (default: host name), GUARD_NODE_PERSPECTIVE (internet,
// office, vpn, vpc…; used once, then Guard's Scanners page owns it), GUARD_NODE_TRANSPORT (auto, ws or poll),
// GUARD_NODE_AUTOUPDATE (1 by default; 0 turns self-update off), HTTPS_PROXY / NO_PROXY for the way to Guard.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// Set at build time (-ldflags "-X main.version=…").
var version = "dev"

type config struct {
	Base, Name, Perspective, StateDir, Transport string
	AutoUpdate                                 bool
}

var cfg config

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func defaultStateDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(env("ProgramData", `C:\ProgramData`), "guard-node")
	}
	if runtime.GOOS == "darwin" {
		if os.Geteuid() == 0 {
			return "/Library/Application Support/guard-node"
		}
		h, _ := os.UserHomeDir()
		return filepath.Join(h, "Library", "Application Support", "guard-node")
	}
	return "/var/lib/guard-node"
}

func loadConfig() {
	host, _ := os.Hostname()
	cfg = config{
		Base:        strings.TrimRight(env("GUARD_URL", "https://guard.vall.fyi"), "/"),
		Name:        env("GUARD_NODE_NAME", host),
		Perspective: os.Getenv("GUARD_NODE_PERSPECTIVE"),
		StateDir:    env("GUARD_STATE_DIR", defaultStateDir()),
		Transport:   strings.ToLower(env("GUARD_NODE_TRANSPORT", "auto")),
		AutoUpdate:  os.Getenv("GUARD_NODE_AUTOUPDATE") != "0" && os.Getenv("GUARD_NODE_AUTOUPDATE") != "false",
	}
}

// logf prints one JSON line (time, message, fields), like Guard's own logs.
func logf(msg string, kv ...any) {
	m := map[string]any{"ts": time.Now().UTC().Format(time.RFC3339Nano), "msg": msg}
	for i := 0; i+1 < len(kv); i += 2 {
		m[fmt.Sprint(kv[i])] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	fmt.Fprintln(os.Stdout, string(b))
}

// guardClient talks to Guard only (enrollment, long polling, downloads); it honours HTTPS_PROXY/NO_PROXY. Target checks
// use their own clients without a proxy: a scan has to come from where the node sits.
var guardClient = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second}}

// credential: VALL_GUARD_API_KEY, else the saved one, else swap GUARD_ENROLL_TOKEN for one at POST /enroll.
func credential(ctx context.Context) (string, error) {
	if k := os.Getenv("VALL_GUARD_API_KEY"); k != "" {
		return k, nil
	}
	file := filepath.Join(cfg.StateDir, "credential")
	if b, err := os.ReadFile(file); err == nil && strings.TrimSpace(string(b)) != "" {
		return strings.TrimSpace(string(b)), nil
	}
	tok := os.Getenv("GUARD_ENROLL_TOKEN")
	if tok == "" {
		return "", errors.New("set GUARD_ENROLL_TOKEN (Guard → Scanners → Enroll a node) or VALL_GUARD_API_KEY")
	}
	host, _ := os.Hostname()
	body, _ := json.Marshal(map[string]string{"token": tok, "name": cfg.Name, "hostname": host, "version": version, "perspective": cfg.Perspective})
	req, _ := http.NewRequestWithContext(ctx, "POST", cfg.Base+"/enroll", strings.NewReader(string(body)))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "vall-guard-node/"+version)
	res, err := guardClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("enrollment failed: %w", err)
	}
	defer res.Body.Close()
	var j struct {
		Credential, NodeID, Name string
		Error                    struct{ Message string }
		Message                  string
	}
	_ = json.NewDecoder(res.Body).Decode(&j)
	if res.StatusCode >= 300 || !strings.HasPrefix(j.Credential, "gnd_") {
		msg := j.Error.Message
		if msg == "" {
			msg = j.Message
		}
		return "", fmt.Errorf("enrollment refused (%d): %s", res.StatusCode, msg)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err == nil {
		err = os.WriteFile(file, []byte(j.Credential), 0o600)
		if err != nil {
			logf("couldn't save the credential in "+cfg.StateDir+": mount a volume there, or the node has to be enrolled again after a restart", "error", err.Error())
		}
	}
	logf("enrolled", "node", j.NodeID, "name", j.Name)
	return j.Credential, nil
}

func usage() {
	fmt.Printf(`guard-node %s: Guard scanner node (https://guard.vall.fyi)

  guard-node                 run (env: GUARD_ENROLL_TOKEN or a saved credential, GUARD_URL, GUARD_NODE_NAME, …)
  guard-node install         install as a service (systemd, launchd or a Windows service) and start it; needs root/admin.
                             Flags: --raw (allow SYN/UDP scans: CAP_NET_RAW on Linux), --no-autoupdate
  guard-node uninstall       stop and remove the service (keeps the state directory)
  guard-node version         print the version
  guard-node pubkey          print the minisign public key releases are signed with
  guard-node verify FILE SIG verify FILE against a minisign signature with that key

Downloads and their signatures: %s/node/download (SHA256SUMS, SHA256SUMS.minisig).
`, version, env("GUARD_URL", "https://guard.vall.fyi"))
}

func main() {
	loadConfig()
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println(version)
			return
		case "pubkey":
			fmt.Print(PublicKeyText)
			return
		case "verify":
			if len(os.Args) != 4 {
				usage()
				os.Exit(2)
			}
			data, err1 := os.ReadFile(os.Args[2])
			sig, err2 := os.ReadFile(os.Args[3])
			if err := errors.Join(err1, err2); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if err := verifyMinisig(data, sig); err != nil {
				fmt.Fprintln(os.Stderr, "signature check failed:", err)
				os.Exit(1)
			}
			fmt.Println("signature OK")
			return
		case "install":
			if err := install(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "install failed:", err)
				os.Exit(1)
			}
			return
		case "uninstall":
			if err := uninstall(); err != nil {
				fmt.Fprintln(os.Stderr, "uninstall failed:", err)
				os.Exit(1)
			}
			return
		case "run":
		case "help", "-h", "--help":
			usage()
			return
		default:
			usage()
			os.Exit(2)
		}
	}
	if runAsService(run) { // Windows service control manager
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx)
	stop()
	if code == 3 { // updated: become the new executable
		if err := restart(); err != nil {
			logf("restart after the update failed", "error", err.Error())
		}
	}
	os.Exit(code)
}

// run is the node: credential, then the connection loop until ctx ends or Guard refuses the credential. The exit code
// tells a supervisor whether to restart: 0 stopped, 1 refused (don't loop), 3 updated (restart into the new binary).
func run(ctx context.Context) int {
	detectCaps()
	key, err := credential(ctx)
	if err != nil {
		logf(err.Error())
		return 2
	}
	if !strings.HasPrefix(key, "vk_live_") && !strings.HasPrefix(key, "gnd_") {
		logf("the credential must be a Node key (vk_live_…) or an enrolled node's credential (gnd_…)")
		return 2
	}
	if caps.Nmap == "" {
		logf("nmap isn't installed: deep scans fall back to TCP connects (install nmap, or use the guard-node image)")
	} else if !caps.Raw {
		logf("no raw-socket permission: nmap uses TCP connect scans and UDP is skipped (docker: --cap-add NET_RAW; service: guard-node install --raw)")
	}
	if u, _ := url.Parse(cfg.Base); u == nil || (u.Scheme != "https" && u.Scheme != "http") {
		logf("GUARD_URL must be an http(s) URL")
		return 2
	}
	return loop(ctx, key)
}
