package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type ctxT = context.Context

func hasFlag(args []string, f string) bool {
	for _, a := range args {
		if a == f {
			return true
		}
	}
	return false
}

// installBinary copies this executable to <dir>/bin, where the service runs it and self-update can replace it.
func installBinary(dir string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		return "", err
	}
	name := "guard-node"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(dir, "bin", name)
	if s, _ := filepath.EvalSymlinks(self); s == dst {
		return dst, nil
	}
	in, err := os.Open(self)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return "", err
	}
	out.Close()
	if runtime.GOOS == "windows" {
		_ = os.Remove(dst + ".old")
		_ = os.Rename(dst, dst+".old")
	}
	return dst, os.Rename(tmp, dst)
}

// serviceEnv: the settings the service starts with (taken from the installer's environment).
func serviceEnv(auto bool) [][2]string {
	out := [][2]string{{"GUARD_URL", cfg.Base}, {"GUARD_NODE_NAME", cfg.Name}, {"GUARD_STATE_DIR", cfg.StateDir}}
	for _, k := range []string{"GUARD_ENROLL_TOKEN", "VALL_GUARD_API_KEY", "GUARD_NODE_PERSPECTIVE", "GUARD_NODE_TRANSPORT", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			out = append(out, [2]string{k, v})
		}
	}
	if !auto {
		out = append(out, [2]string{"GUARD_NODE_AUTOUPDATE", "0"})
	}
	return out
}

func envFile(auto bool) string {
	var b strings.Builder
	b.WriteString("# guard-node settings (guard-node install). GUARD_ENROLL_TOKEN is used once: the credential is then kept in GUARD_STATE_DIR.\n")
	for _, kv := range serviceEnv(auto) {
		fmt.Fprintf(&b, "%s=%s\n", kv[0], strings.ReplaceAll(kv[1], "\n", ""))
	}
	return b.String()
}
