package server

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/klinux/artex/db"
)

// Task client certificates (mutual TLS with a target, traffic/clientcert.go).
// The operator uploads a certificate and its private key for one target host
// of a task; the capture proxy presents it when that target asks for a client
// certificate. The key is write-only: no route returns it, and the agents
// never see it.

// maxClientCertBody bounds an upload: the PEM limits of db plus JSON overhead.
const maxClientCertBody = 128 << 10

func (s *Server) listTaskClientCerts(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	list, err := s.m.PG().TaskClientCerts(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) addTaskClientCert(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	var req struct {
		Host    string `json:"host"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		Note    string `json:"note"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxClientCertBody)
	if err := decode(w, r, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	approver := s.approver(r)
	if approver == "" {
		writeErr(w, 403, "uploading a client certificate needs an authenticated operator")
		return
	}
	c, err := s.m.PG().UpsertTaskClientCert(id, db.TaskClientCertInput{
		Host: req.Host, CertPEM: req.CertPEM, KeyPEM: req.KeyPEM, Note: req.Note, AddedBy: approver,
	})
	if errors.Is(err, db.ErrTaskClientCertInvalid) {
		writeErr(w, 400, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slog.Info("[client-cert] stored", "task", id, "host", c.Host, "sha256", c.Fingerprint, "not_after", c.NotAfter, "by", approver)
	writeJSON(w, 201, c)
}

func (s *Server) deleteTaskClientCert(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskCredentialTaskID(w, r)
	if !ok {
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, 400, "invalid client certificate id")
		return
	}
	if err := s.m.PG().DeleteTaskClientCert(id, cid); err != nil {
		if errors.Is(err, db.ErrTaskClientCertNotFound) {
			writeErr(w, 404, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	slog.Info("[client-cert] removed", "task", id, "id", cid, "by", s.approver(r))
	writeJSON(w, 200, map[string]any{"ok": true})
}
