package main

// minisign signatures (https://jedisct1.github.io/minisign/): releases are signed with an Ed25519 key that stays with
// Guard's other secrets; the public key is embedded here. Prehashed ("ED", BLAKE2b-512) and legacy ("Ed") signatures
// are both checked, and the trusted comment's global signature too.

import (
	_ "embed"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/blake2b"
)

//go:embed minisign.pub
var PublicKeyText string

func publicKey() (keyID []byte, pk ed25519.PublicKey, err error) {
	lines := strings.Split(strings.TrimSpace(PublicKeyText), "\n")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1]))
	if err != nil || len(raw) != 42 || string(raw[:2]) != "Ed" {
		return nil, nil, errors.New("bad embedded public key")
	}
	return raw[2:10], ed25519.PublicKey(raw[10:]), nil
}

// verifyMinisig checks data against a .minisig file's contents.
func verifyMinisig(data, sigFile []byte) error {
	keyID, pk, err := publicKey()
	if err != nil {
		return err
	}
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(sigFile)), "\r\n", "\n"), "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return errors.New("malformed signature file")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(sig) != 74 {
		return errors.New("malformed signature")
	}
	if !bytes.Equal(sig[2:10], keyID) {
		return errors.New("signed with a different key")
	}
	msg := data
	switch string(sig[:2]) {
	case "ED":
		h := blake2b.Sum512(data)
		msg = h[:]
	case "Ed":
	default:
		return errors.New("unknown signature algorithm")
	}
	if !ed25519.Verify(pk, msg, sig[10:]) {
		return errors.New("signature doesn't match")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	trusted := strings.TrimPrefix(lines[2], "trusted comment: ")
	if err != nil || !ed25519.Verify(pk, append(append([]byte{}, sig[10:]...), trusted...), global) {
		return errors.New("trusted comment signature doesn't match")
	}
	return nil
}
