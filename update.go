package main

// Self-update: Guard advertises the node version it serves (hello.ack / config "latest"). When it is newer, the node
// finishes its jobs, downloads its platform's binary, SHA256SUMS and SHA256SUMS.minisig from Guard, checks the signature
// with the embedded public key and the binary's hash against the signed list, swaps its own executable and restarts.
// GUARD_NODE_AUTOUPDATE=0 turns this off.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// newer: dotted numeric versions (1.0.10 > 1.0.9); "dev" builds never update themselves.
func newer(a, b string) bool {
	if b == "dev" || a == "" {
		return false
	}
	pa, pb := strings.Split(strings.SplitN(a, "-", 2)[0], "."), strings.Split(strings.SplitN(b, "-", 2)[0], ".")
	for i := range max(len(pa), len(pb)) {
		x, y := 0, 0
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func platform() string {
	arch := runtime.GOARCH
	if arch == "arm" {
		arch = "armv7"
	}
	return runtime.GOOS + "-" + arch
}

func assetName() string {
	n := "guard-node-" + platform()
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	return n
}

func fetch(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", cfg.Base+path, nil)
	req.Header.Set("user-agent", "vall-guard-node/"+version)
	res, err := guardClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", path, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: too large", path)
	}
	return b, err
}

// signedSum: the sha256 the signed SHA256SUMS lists for name, and the version it names.
func signedSum(sums, sig []byte, name string) (string, string, error) {
	if err := verifyMinisig(sums, sig); err != nil {
		return "", "", err
	}
	sum, ver := "", ""
	sc := bufio.NewScanner(strings.NewReader(string(sums)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			sum = f[0]
		}
		if len(f) == 3 && f[0] == "#" && f[1] == "version" {
			ver = f[2]
		}
	}
	if sum == "" {
		return "", "", fmt.Errorf("%s isn't in the signed list", name)
	}
	return sum, ver, nil
}

func selfUpdate(ctx context.Context, want string) error {
	uctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	sums, err := fetch(uctx, "/node/download/SHA256SUMS", 1<<16)
	if err != nil {
		return err
	}
	sig, err := fetch(uctx, "/node/download/SHA256SUMS.minisig", 1<<12)
	if err != nil {
		return err
	}
	sum, ver, err := signedSum(sums, sig, assetName())
	if err != nil {
		return err
	}
	if ver != want {
		return fmt.Errorf("the signed list is for %s, Guard advertised %s", ver, want)
	}
	bin, err := fetch(uctx, "/node/download/"+platform(), 200<<20)
	if err != nil {
		return err
	}
	h := sha256.Sum256(bin)
	if hex.EncodeToString(h[:]) != sum {
		return errors.New("the download doesn't match its signed checksum")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return fmt.Errorf("can't write next to %s (%w): update it by hand or run the node from a writable place", exe, err)
	}
	if runtime.GOOS == "windows" { // a running .exe can be renamed but not replaced
		_ = os.Remove(exe + ".old")
		if err := os.Rename(exe, exe+".old"); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
