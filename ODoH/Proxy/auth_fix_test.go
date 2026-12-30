package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestClientIPIgnoresSpoofableHeaders(t *testing.T) {
	t.Setenv("RENDER", "")
	t.Setenv("TRUSTED_IP_HEADER", "")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("X-Real-IP", "198.51.100.2")
	r.Header.Set("CF-Connecting-IP", "198.51.100.3")
	if got := clientIP(r); got != "192.0.2.1" {
		t.Fatalf("clientIP = %q", got)
	}

	t.Setenv("RENDER", "true")
	if got := clientIP(r); got != "198.51.100.3" {
		t.Fatalf("on Render clientIP = %q", got)
	}
	r.Header.Set("CF-Connecting-IP", "garbage")
	if got := clientIP(r); got != "192.0.2.1" {
		t.Fatalf("invalid header: clientIP = %q", got)
	}
}

func TestOldDefaultPasswordIsNotRestored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	old := sha256.Sum256([]byte("admin"))
	err := saveConfigFile(path, persistedConfig{AdminUser: "admin", PassHashHex: hex.EncodeToString(old[:]), MustChangePW: true})
	if err != nil {
		t.Fatal(err)
	}
	am := newAuthManager(path, "admin", "new-secret", true, 1, 1)
	if am.verify("admin", "admin") || !am.verify("admin", "new-secret") {
		t.Fatal("old default password still in effect")
	}
}

func TestRandomPassword(t *testing.T) {
	a, errA := randomPassword()
	b, errB := randomPassword()
	if errA != nil || errB != nil || len(a) != 32 || a == b {
		t.Fatal("bad random password")
	}
}
