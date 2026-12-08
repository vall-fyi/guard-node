// guard-sign: makes the release signing key and signs files in minisign's format (prehashed, BLAKE2b-512 + Ed25519), so
// `minisign -Vm FILE -P <key>` and `guard-node verify` both check them. The secret key file is base64(key id ‖ seed).
//
//	guard-sign keygen SECRET_FILE PUBLIC_FILE
//	guard-sign sign SECRET_FILE FILE [trusted comment]   → FILE.minisig
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
)

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }

func main() {
	if len(os.Args) < 4 {
		die("usage: guard-sign keygen SECRET PUBLIC | guard-sign sign SECRET FILE [comment]")
	}
	switch os.Args[1] {
	case "keygen":
		if _, err := os.Stat(os.Args[2]); err == nil {
			die("%s exists: not overwriting a signing key", os.Args[2])
		}
		id := make([]byte, 8)
		_, _ = rand.Read(id)
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		sec := base64.StdEncoding.EncodeToString(append(id, priv.Seed()...))
		if err := os.WriteFile(os.Args[2], []byte(sec+"\n"), 0o600); err != nil {
			die("%v", err)
		}
		pk := base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id...), pub...))
		txt := fmt.Sprintf("untrusted comment: minisign public key %X\n%s\n", reverse(id), pk)
		if err := os.WriteFile(os.Args[3], []byte(txt), 0o644); err != nil {
			die("%v", err)
		}
	case "sign":
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			die("%v", err)
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(b) != 40 {
			die("bad secret key file")
		}
		id, priv := b[:8], ed25519.NewKeyFromSeed(b[8:])
		data, err := os.ReadFile(os.Args[3])
		if err != nil {
			die("%v", err)
		}
		h := blake2b.Sum512(data)
		sig := ed25519.Sign(priv, h[:])
		comment := fmt.Sprintf("timestamp:%d\tfile:%s\thashed", time.Now().Unix(), baseName(os.Args[3]))
		if len(os.Args) > 4 {
			comment = os.Args[4]
		}
		global := ed25519.Sign(priv, append(append([]byte{}, sig...), comment...))
		out := fmt.Sprintf("untrusted comment: signature from guard-node release key\n%s\ntrusted comment: %s\n%s\n",
			base64.StdEncoding.EncodeToString(append(append([]byte("ED"), id...), sig...)), comment, base64.StdEncoding.EncodeToString(global))
		if err := os.WriteFile(os.Args[3]+".minisig", []byte(out), 0o644); err != nil {
			die("%v", err)
		}
	default:
		die("unknown command %s", os.Args[1])
	}
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
