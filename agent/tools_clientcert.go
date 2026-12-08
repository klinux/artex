package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/klinux/artex/db"
)

// Client certificate tools (mutual TLS, traffic/clientcert.go). A worker that
// obtains a client certificate during the test (an enrolment flow, a leaked
// key pair) registers it for one target host; the capture proxy then presents
// it when that host asks for a client certificate, so the agent's own
// requests need no --cert. The key is stored encrypted on the server and is
// never returned by any tool.
//
// The host is the call's declared target (intercept.extractDeclared), so the
// task's target gate decides it like any other new target. An agent never
// replaces a certificate the operator registered.

func (t *ToolSet) clientCertTaskID(tool string) (int64, actool.Result, bool) {
	if t.ts == nil {
		return 0, actool.Errorf(tool + " is not enabled: task store is not initialized"), false
	}
	if t.taskID > 0 {
		return t.taskID, actool.Result{}, true
	}
	id, err := t.ts.TaskID()
	if err != nil || id <= 0 {
		return 0, actool.Errorf(tool + " is only available inside a task"), false
	}
	t.taskID = id
	return id, actool.Result{}, true
}

func (t *ToolSet) registerClientCert() actool.CoreTool {
	return writeTool(
		"register_client_cert",
		"Register a TLS client certificate you obtained during this test (for example from an enrolment flow or a leaked key pair) for one target host that requires mutual TLS. "+
			"After this, the capture proxy presents it automatically whenever that host asks for a client certificate: send your requests through the proxy as usual, without --cert/--key. "+
			"The host is an exact name or IP (no wildcard, port or scheme) and goes through the target gate like any new target. "+
			"The key must be unencrypted PEM and match the certificate; the certificate must be currently valid. "+
			"The key is stored encrypted and never returned; do not copy it into findings, facts or notes. Registering the same host again replaces your earlier entry, but never one the operator registered.\n"+
			"Returns: {id, host, fingerprint, subject, not_after}.",
		obj(map[string]any{
			"host":     str("exact target host the certificate is for (e.g. api.target.example.com)"),
			"cert_pem": str("PEM certificate, leaf first, optionally followed by its intermediates"),
			"key_pem":  str("matching unencrypted PEM private key"),
			"note":     str("optional: where the certificate came from"),
		}, "host", "cert_pem", "key_pem"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host    string `json:"host"`
				CertPEM string `json:"cert_pem"`
				KeyPEM  string `json:"key_pem"`
				Note    string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			taskID, res, ok := t.clientCertTaskID("register_client_cert")
			if !ok {
				return res, nil
			}
			c, err := t.ts.UpsertTaskClientCert(taskID, db.TaskClientCertInput{
				Host: a.Host, CertPEM: a.CertPEM, KeyPEM: a.KeyPEM, Note: a.Note,
				Source: "agent", AddedBy: "agent:" + t.worker,
			})
			if errors.Is(err, db.ErrTaskClientCertInvalid) || errors.Is(err, db.ErrTaskClientCertOperatorOwned) {
				return actool.Errorf("register_client_cert: " + err.Error()), nil
			}
			if err != nil {
				return actool.Errorf("register_client_cert failed: " + err.Error()), nil
			}
			slog.Info("[client-cert] registered by an agent", "task", taskID, "worker", t.worker, "host", c.Host, "sha256", c.Fingerprint, "not_after", c.NotAfter)
			return jsonResult(map[string]any{
				"id": c.ID, "host": c.Host, "fingerprint": c.Fingerprint, "subject": c.Subject, "not_after": c.NotAfter,
			})
		})
}

func (t *ToolSet) listClientCerts() actool.CoreTool {
	return writeTool(
		"list_client_certs",
		"List the hosts of this task that have a TLS client certificate registered (by the operator or an agent). The capture proxy presents it automatically when that host asks for a client certificate. Returns public fields only, never a key.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			taskID, res, ok := t.clientCertTaskID("list_client_certs")
			if !ok {
				return res, nil
			}
			list, err := t.ts.TaskClientCerts(taskID)
			if err != nil {
				return actool.Errorf("list_client_certs failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(list))
			for _, c := range list {
				out = append(out, map[string]any{
					"host": c.Host, "source": c.Source, "fingerprint": c.Fingerprint,
					"subject": c.Subject, "not_after": c.NotAfter,
				})
			}
			return jsonResult(map[string]any{"client_certs": out})
		})
}
