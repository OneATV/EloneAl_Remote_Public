// er-id-demo is a LOCAL ONLY identity registration diagnostic.
// It is not a remote desktop agent and MUST NOT be used to authorize sessions.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"elonealremote/server/internal/identity"
)

const api = "http://127.0.0.1:8080"

func main() {
	defaultDir, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defaultPath := filepath.Join(defaultDir, "eloneal-remote", "demo-device.key")
	keyFile := flag.String("identity", defaultPath, "local demo identity file, mode 0600")
	flag.Parse()

	privateKey, err := loadOrCreateKey(*keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "identity:", err)
		os.Exit(1)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey))
	client := &http.Client{Timeout: 7 * time.Second}
	var challenge struct {
		ID       string `json:"challenge_id"`
		Nonce    string `json:"nonce"`
		ServerID string `json:"server_identity"`
	}
	if err := post(client, "/v1/devices/challenge", map[string]string{
		"public_key": publicKey,
	}, &challenge); err != nil {
		fmt.Fprintln(os.Stderr, "challenge:", err)
		os.Exit(1)
	}

	signature := ed25519.Sign(privateKey, identity.Message(
		challenge.ServerID, challenge.ID, challenge.Nonce, publicKey,
	))
	var result struct {
		ID      string `json:"device_id"`
		Created bool   `json:"created"`
	}
	if err := post(client, "/v1/devices/register", map[string]string{
		"challenge_id": challenge.ID,
		"public_key":   publicKey,
		"signature":    base64.RawURLEncoding.EncodeToString(signature),
	}, &result); err != nil {
		fmt.Fprintln(os.Stderr, "registration:", err)
		os.Exit(1)
	}
	if len(result.ID) != 9 {
		fmt.Fprintln(os.Stderr, "unexpected server ID")
		os.Exit(1)
	}
	fmt.Printf("EloneAl Remote test device ID: %s %s %s\n",
		result.ID[:3], result.ID[3:6], result.ID[6:])
	fmt.Printf("New registration: %t\n", result.Created)
	fmt.Printf("Identity file: %s\n", *keyFile)
}

func post(client *http.Client, path string, input, output any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, api+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("server status %d: %s", resp.StatusCode, b)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2048)).Decode(output)
}

func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("identity file must be regular and mode 0600")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		seed, err := base64.RawURLEncoding.DecodeString(string(bytes.TrimSpace(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("invalid saved identity")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	_, writeErr := fmt.Fprintln(f, base64.RawURLEncoding.EncodeToString(privateKey.Seed()))
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return nil, errors.New("unable to save identity")
	}
	return privateKey, nil
}
