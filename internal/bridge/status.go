package bridge

import (
	"context"
	"net/http"
	"time"
)

type connectionStatus struct {
	Status string `json:"status"`
	Stage  string `json:"stage,omitempty"`
}

type serviceStatus struct {
	Sender    string           `json:"sender,omitempty"`
	SMTPLogin string           `json:"smtp_login,omitempty"`
	SMTP      connectionStatus `json:"smtp"`
	IMAP      connectionStatus `json:"imap"`
	Archive   archiveResult    `json:"sent_archive"`
}

func (a *app) getStatus(ctx context.Context) serviceStatus {
	result := serviceStatus{
		SMTP:    connectionStatus{Status: "unconfigured"},
		IMAP:    connectionStatus{Status: "unconfigured"},
		Archive: archiveResult{Status: "unavailable"},
	}
	var cfg smtpConfig
	var configured bool
	a.store.view(func(d database) {
		configured = d.SMTP != "" && a.store.decrypt(d.SMTP, &cfg) == nil
	})
	if !configured {
		return result
	}
	result.Sender, result.SMTPLogin = cfg.From, cfg.Username
	select {
	case a.smtpTests <- struct{}{}:
		defer func() { <-a.smtpTests }()
	case <-ctx.Done():
		result.SMTP.Status, result.IMAP.Status = "unchecked", "unchecked"
		return result
	}
	// Probe SMTP authentication only. Do not begin a mail transaction.
	if conn, f := a.openSMTP(ctx, cfg); f.Status != "" {
		result.SMTP = connectionStatus{Status: "failed", Stage: f.Stage}
	} else {
		conn.close()
		result.SMTP.Status = "connected"
	}
	if cfg.Username == "" {
		result.Archive.Stage = "no_authenticated_login"
		return result
	}
	target := a.imapTarget(cfg)
	c, stage := a.openIMAP(ctx, target, cfg.Password)
	if stage != "" {
		result.IMAP = connectionStatus{Status: "failed", Stage: stage}
		return result
	}
	defer c.close()
	result.IMAP.Status = "connected"
	folder, err := c.sentFolder(target.Folder)
	if err != nil {
		result.Archive.Stage = "sent_folder"
		return result
	}
	if _, err := c.run("EXAMINE "+imapQuote(folder), nil, nil); err != nil {
		result.Archive.Stage = "sent_folder"
		return result
	}
	result.Archive = archiveResult{Status: "ready", Folder: folder}
	return result
}

func (a *app) statusEndpoint(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.bearer(w, r); !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	jsonResponse(w, http.StatusOK, a.getStatus(ctx))
}
