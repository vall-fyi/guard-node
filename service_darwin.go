package main

import (
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const plistPath = "/Library/LaunchDaemons/fyi.vall.guard-node.plist"

func runAsService(func(ctxT) int) bool { return false }

// install: a launchd daemon (runs as root, so nmap can use raw sockets) with the settings in its plist (0600).
func install(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("run it as root (sudo)")
	}
	bin, err := installBinary(cfg.StateDir)
	if err != nil {
		return err
	}
	_ = os.Chmod(cfg.StateDir, 0o700)
	var envs strings.Builder
	for _, kv := range serviceEnv(!hasFlag(args, "--no-autoupdate")) {
		fmt.Fprintf(&envs, "\t\t<key>%s</key><string>%s</string>\n", html.EscapeString(kv[0]), html.EscapeString(kv[1]))
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
	<key>Label</key><string>fyi.vall.guard-node</string>
	<key>ProgramArguments</key><array><string>%s</string><string>run</string></array>
	<key>EnvironmentVariables</key><dict>
		<key>PATH</key><string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
%s	</dict>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>StandardOutPath</key><string>/Library/Logs/guard-node.log</string>
	<key>StandardErrorPath</key><string>/Library/Logs/guard-node.log</string>
</dict></plist>
`, html.EscapeString(bin), envs.String())
	_ = exec.Command("launchctl", "bootout", "system", plistPath).Run()
	if err := os.WriteFile(plistPath, []byte(plist), 0o600); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl: %s", strings.TrimSpace(string(out)))
	}
	_ = os.MkdirAll("/usr/local/bin", 0o755)
	_ = os.Remove("/usr/local/bin/guard-node")
	_ = os.Symlink(bin, "/usr/local/bin/guard-node")
	fmt.Printf("guard-node is installed and running (launchd fyi.vall.guard-node, state in %s).\nLogs: tail -f /Library/Logs/guard-node.log\n", cfg.StateDir)
	if _, err := exec.LookPath("nmap"); err != nil {
		fmt.Println("nmap isn't installed: deep scans use TCP connects only. brew install nmap, then: sudo launchctl kickstart -k system/fyi.vall.guard-node")
	}
	return nil
}

func uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("run it as root (sudo)")
	}
	_ = exec.Command("launchctl", "bootout", "system", plistPath).Run()
	_ = os.Remove(plistPath)
	if l, _ := os.Readlink("/usr/local/bin/guard-node"); strings.HasPrefix(l, cfg.StateDir) {
		_ = os.Remove("/usr/local/bin/guard-node")
	}
	_ = os.RemoveAll(filepath.Join(cfg.StateDir, "bin"))
	fmt.Printf("guard-node removed. Its credential stays in %s.\n", cfg.StateDir)
	return nil
}
