package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func clientCertPEMs(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "api-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
}

// The operator uploads, lists and removes a task's client certificates; the
// private key is write-only.
func TestTaskClientCertsAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	resp := request("POST", "/api/tasks", `{
		"description": "client cert api test",
		"goal": "Verify mutual TLS handling against the lab target at http://127.0.0.1:9/v1 and record the outcome."
	}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create task: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("bad create response: %s", resp.Body.String())
	}
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM tasks WHERE description = 'client cert api test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM explorations WHERE description = 'client cert api test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = '127.0.0.1'`)
	})
	base := "/api/tasks/" + created.ID + "/client-certs"

	certPEM, keyPEM := clientCertPEMs(t)
	body, _ := json.Marshal(map[string]string{"host": "MTLS.Example.com", "cert_pem": certPEM, "key_pem": keyPEM, "note": "lab"})
	resp = request("POST", base, string(body))
	if resp.Code != http.StatusCreated {
		t.Fatalf("upload: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), "PRIVATE KEY") || strings.Contains(resp.Body.String(), "key_pem") {
		t.Fatalf("the upload response carries the key: %s", resp.Body.String())
	}
	var added struct {
		ID          int64  `json:"id"`
		Host        string `json:"host"`
		Fingerprint string `json:"fingerprint"`
		AddedBy     string `json:"added_by"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &added); err != nil || added.Host != "mtls.example.com" || added.Fingerprint == "" || added.AddedBy == "" {
		t.Fatalf("bad upload response: %s", resp.Body.String())
	}

	resp = request("GET", base, "")
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), `"mtls.example.com"`) {
		t.Fatalf("list: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), "PRIVATE KEY") || strings.Contains(resp.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("the list carries PEM data: %s", resp.Body.String())
	}

	bad, _ := json.Marshal(map[string]string{"host": "*.example.com", "cert_pem": certPEM, "key_pem": keyPEM})
	if resp = request("POST", base, string(bad)); resp.Code != http.StatusBadRequest {
		t.Fatalf("wildcard host: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if resp = request("POST", base, `{"host":"h.example.com","cert_pem":"`+strings.Repeat("A", maxClientCertBody)+`"}`); resp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: HTTP %d", resp.Code)
	}
	if resp = request("POST", "/api/tasks/999999999/client-certs", string(body)); resp.Code != http.StatusNotFound {
		t.Fatalf("unknown task: HTTP %d", resp.Code)
	}

	if resp = request("DELETE", fmt.Sprintf("%s/%d", base, added.ID), ""); resp.Code != http.StatusOK {
		t.Fatalf("delete: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if resp = request("DELETE", fmt.Sprintf("%s/%d", base, added.ID), ""); resp.Code != http.StatusNotFound {
		t.Fatalf("second delete: HTTP %d", resp.Code)
	}
}
