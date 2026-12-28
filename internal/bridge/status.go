package bridge

import (
	"context"
	"net/http"
	"strings"
	"time"
)

const statusTimeout = 35 * time.Second

type connectionStatus struct {
	Status string `json:"status"`
	Stage  string `json:"stage,omitempty"`
}

type serviceStatus struct {
	Sender     string           `json:"sender,omitempty"`
	SMTPLogin  string           `json:"smtp_login,omitempty"`
	SMTP       connectionStatus `json:"smtp"`
	IMAP       connectionStatus `json:"imap"`
	Archive    archiveResult    `json:"sent_archive"`
	smtpError  string
	sentFolder string
}

type statusResult struct {
	Status             string    `json:"status"`
	ConfiguredSender   string    `json:"configured_sender"`
	SMTPConnected      bool      `json:"smtp_connected"`
	IMAPConnected      bool      `json:"imap_connected"`
	SentArchiveEnabled bool      `json:"sent_archive_enabled"`
	SentFolder         string    `json:"sent_folder"`
	CheckedAt          time.Time `json:"checked_at"`
	Error              string    `json:"error,omitempty"`
}

func (a *app) mcpStatus(ctx context.Context) statusResult {
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	probe := a.getStatus(ctx)
	result := statusResult{
		Status:             "ok",
		ConfiguredSender:   probe.Sender,
		SMTPConnected:      probe.SMTP.Status == "connected",
		IMAPConnected:      probe.IMAP.Status == "connected",
		SentArchiveEnabled: probe.SMTPLogin != "",
		SentFolder:         probe.sentFolder,
		CheckedAt:          time.Now().UTC(),
	}
	switch probe.SMTP.Status {
	case "unconfigured":
		result.Status = "unconfigured"
		result.Error = "SMTP settings are unavailable. Configure SMTP in the dashboard."
		return result
	case "unchecked":
		result.Status = "failed"
		result.Error = "The mail check timed out or was canceled before it started."
		return result
	}

	var problems []string
	if !result.SMTPConnected {
		problems = append(problems, probe.smtpError)
	}
	switch probe.IMAP.Stage {
	case "connect":
		problems = append(problems, "Could not connect to IMAP. Check the hostname and port.")
	case "tls":
		problems = append(problems, "IMAP TLS failed. Check the certificate, hostname and port.")
	case "greeting":
		problems = append(problems, "The IMAP server did not return a valid greeting.")
	case "auth":
		problems = append(problems, "IMAP authentication failed. Check the mailbox credentials and provider settings.")
	}
	if probe.Archive.Stage == "sent_folder" {
		problems = append(problems, "Could not find or open the Sent folder in read-only mode. Check its name and access permissions.")
	}
	if len(problems) > 0 {
		result.Status = "failed"
		result.Error = strings.Join(problems, " ")
	}
	return result
}

func (a *app) getStatus(ctx context.Context) serviceStatus {
	result := serviceStatus{
		SMTP:       connectionStatus{Status: "unconfigured"},
		IMAP:       connectionStatus{Status: "unconfigured"},
		Archive:    archiveResult{Status: "unavailable"},
		sentFolder: a.imap.Folder,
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
		result.smtpError = "SMTP check failed. " + f.Message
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
	result.sentFolder = folder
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
	ctx, cancel := context.WithTimeout(r.Context(), statusTimeout)
	defer cancel()
	jsonResponse(w, http.StatusOK, a.getStatus(ctx))
}
