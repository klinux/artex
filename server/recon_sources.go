package server

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Recon sources (D6, design section 6; "P2b status" in 5.11): passive-recon
// APIs that task traffic may reach through the ARTEX proxies without a
// per-task approval. Proxy only (the firewall never gets them), initially
// empty, one exact host and one port per entry (intercept.ValidateReconSource),
// every change stored with its approver (the session's JWT subject) and the
// entry before and after (db.ReconSourceChange), and logged.
//
// TODO(P2c-2): removing an entry must close the flows it admitted (5.7.1),
// with traffic.RevokeWhere on every scope.

func (s *Server) targetGateListReconSources(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListReconSources()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"recon_sources": list})
}

func (s *Server) targetGateAddReconSource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		Note string `json:"note"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	approver := s.approver(r)
	if approver == "" {
		writeErr(w, 403, "a recon source change needs an authenticated approver")
		return
	}
	host, err := intercept.ValidateReconSource(req.Host, req.Port)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	src, err := pg.AddReconSource(host, req.Port, req.Note, approver)
	if errors.Is(err, db.ErrReconSourceExists) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slog.Info("[target-gate] recon source added (proxy only)", "host", src.Host, "port", src.Port, "approver", approver)
	writeJSON(w, 201, map[string]any{"recon_source": src})
}

func (s *Server) targetGateRemoveReconSource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	approver := s.approver(r)
	if approver == "" {
		writeErr(w, 403, "a recon source change needs an authenticated approver")
		return
	}
	src, err := pg.RemoveReconSource(id, approver)
	if errors.Is(err, db.ErrReconSourceNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slog.Info("[target-gate] recon source removed", "host", src.Host, "port", src.Port, "approver", approver)
	writeJSON(w, 200, map[string]any{"removed": src})
}

func (s *Server) targetGateReconSourceHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	changes, err := pg.ListReconSourceLog(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"changes": changes})
}
