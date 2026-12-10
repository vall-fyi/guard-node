package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const unitPath = "/etc/systemd/system/guard-node.service"
const envPath = "/etc/guard-node.env"

func runAsService(func(ctxT) int) bool { return false }

// install: the binary into the state directory (so self-update can replace it), a guard-node system user, an env file
// (0600) and a hardened systemd unit; --raw grants CAP_NET_RAW only (enough for nmap
// --privileged SYN and UDP scans; NET_ADMIN isn't needed).
func install(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("run it as root (sudo)")
	}
	raw, auto := hasFlag(args, "--raw"), !hasFlag(args, "--no-autoupdate")
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd isn't available: run `guard-node` under your own supervisor instead")
	}
	dir := cfg.StateDir
	bin, err := installBinary(dir)
	if err != nil {
		return err
	}
	if exec.Command("id", "-u", "guard-node").Run() != nil {
		if out, err := exec.Command("useradd", "--system", "--home-dir", dir, "--no-create-home", "--shell", "/usr/sbin/nologin", "guard-node").CombinedOutput(); err != nil {
			return fmt.Errorf("useradd: %s", strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("chown", "-R", "guard-node:guard-node", dir).CombinedOutput(); err != nil {
		return fmt.Errorf("chown: %s", strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(dir, 0o700)
	if err := os.WriteFile(envPath, []byte(envFile(auto)), 0o600); err != nil {
		return err
	}
	capLine := "CapabilityBoundingSet=\nAmbientCapabilities="
	if raw {
		capLine = "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW"
	}
	unit := fmt.Sprintf(`[Unit]
Description=Guard scanner node (vall.fyi)
Documentation=https://help.vall.fyi/guard/
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=%s
ExecStart=%s run
User=guard-node
Group=guard-node
Restart=always
RestartSec=5
%s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths=%s

[Install]
WantedBy=multi-user.target
`, envPath, bin, capLine, dir)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	for _, c := range [][]string{{"daemon-reload"}, {"enable", "guard-node"}, {"restart", "guard-node"}} {
		if out, err := exec.Command("systemctl", c...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %s", c[0], strings.TrimSpace(string(out)))
		}
	}
	_ = os.Remove("/usr/local/bin/guard-node")
	_ = os.Symlink(bin, "/usr/local/bin/guard-node")
	fmt.Printf("guard-node is installed and running (systemd unit guard-node, state in %s).\nLogs: journalctl -u guard-node -f\n", dir)
	if _, err := exec.LookPath("nmap"); err != nil {
		fmt.Println("nmap isn't installed: deep scans use TCP connects only. Install it (apt install nmap / dnf install nmap) and restart: systemctl restart guard-node")
	}
	return nil
}

func uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("run it as root (sudo)")
	}
	_ = exec.Command("systemctl", "disable", "--now", "guard-node").Run()
	_ = os.Remove(unitPath)
	_ = os.Remove(envPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if l, _ := os.Readlink("/usr/local/bin/guard-node"); strings.HasPrefix(l, cfg.StateDir) {
		_ = os.Remove("/usr/local/bin/guard-node")
	}
	_ = os.RemoveAll(filepath.Join(cfg.StateDir, "bin"))
	fmt.Printf("guard-node removed. Its credential stays in %s (delete the folder to forget it; remove the node on Guard → Scanners too).\n", cfg.StateDir)
	return nil
}
