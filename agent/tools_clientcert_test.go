package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klinux/artex/db"
)

func agentClientCertPEM(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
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

func TestClientCertTools(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("client-cert-tool-test", "Test mTLS on https://mtls.lab.local/", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)

	cert, key := agentClientCertPEM(t, "enrolled")
	in, _ := json.Marshal(map[string]string{"host": "MTLS.lab.local", "cert_pem": cert, "key_pem": key, "note": "enrolment flow"})
	res, err := ts.registerClientCert().Call(t.Context(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("register: %v %s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, `"mtls.lab.local"`) || !strings.Contains(out, "fingerprint") || strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("register result: %s", out)
	}

	// Stored as the agent's, with the worker named.
	list, err := d.TaskClientCerts(task.ID)
	if err != nil || len(list) != 1 || list[0].Source != "agent" || list[0].AddedBy != "agent:worker" {
		t.Fatalf("stored: %+v %v", list, err)
	}
	if p, err := d.TaskClientCertFor(task.ID, "mtls.lab.local"); err != nil || p == nil {
		t.Fatalf("lookup after register: %v %v", p, err)
	}

	// The list tool shows the host and never a key.
	res, err = ts.listClientCerts().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "mtls.lab.local") || strings.Contains(res.Flatten(), "PRIVATE KEY") {
		t.Fatalf("list: %v %s", err, res.Flatten())
	}

	// The operator's entry for a host cannot be replaced by an agent, and the
	// operator's upload replaces the agent's.
	opCert, opKey := agentClientCertPEM(t, "operator")
	if _, err := d.UpsertTaskClientCert(task.ID, db.TaskClientCertInput{Host: "op.lab.local", CertPEM: opCert, KeyPEM: opKey, AddedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	in, _ = json.Marshal(map[string]string{"host": "op.lab.local", "cert_pem": cert, "key_pem": key})
	res, err = ts.registerClientCert().Call(t.Context(), in, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "operator") {
		t.Fatalf("agent replaced the operator's entry: %v %s", err, res.Flatten())
	}
	if _, err := d.UpsertTaskClientCert(task.ID, db.TaskClientCertInput{Host: "mtls.lab.local", CertPEM: opCert, KeyPEM: opKey, AddedBy: "op"}); err != nil {
		t.Fatalf("operator replacing the agent's entry: %v", err)
	}
	if list, _ := d.TaskClientCerts(task.ID); len(list) != 2 || list[0].Source != "user" || list[1].Source != "user" {
		t.Fatalf("after operator replace: %+v", list)
	}

	// Invalid input is refused with the reason.
	in, _ = json.Marshal(map[string]string{"host": "*.lab.local", "cert_pem": cert, "key_pem": key})
	if res, _ = ts.registerClientCert().Call(t.Context(), in, nil); !res.IsError || !strings.Contains(res.Flatten(), "wildcard") {
		t.Fatalf("wildcard: %s", res.Flatten())
	}
}

// Both tools reach the worker and the pentest agent by default.
func TestClientCertToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	names := toolNameSet(ts.WorkerTools())
	for _, n := range []string{"register_client_cert", "list_client_certs"} {
		if !names[n] {
			t.Errorf("WorkerTools missing %s", n)
		}
		var agents []string
		for _, sd := range BuiltinToolSeeds() {
			if sd.Key == n {
				agents = append(agents, sd.Agents...)
			}
		}
		// worker only: a pentest conversation has no task, so the tools would refuse.
		if !slices.Contains(agents, "worker") {
			t.Errorf("%s seeded for %v, want worker", n, agents)
		}
		if slices.Contains(agents, "pentest") {
			t.Errorf("%s seeded for pentest, which has no task", n)
		}
	}
	// Without a task store the tools refuse instead of panicking.
	if res, _ := ts.listClientCerts().Call(t.Context(), json.RawMessage(`{}`), nil); !res.IsError {
		t.Error("list without a store: want an error")
	}
}
