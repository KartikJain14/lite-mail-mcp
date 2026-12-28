package bridge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type smtpConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	Password   string `json:"password,omitempty"`
	From       string `json:"from"`
	Name       string `json:"name"`
	Encryption string `json:"encryption"`
}

func headerValue(v string) bool {
	return utf8.ValidString(v) && strings.IndexFunc(v, unicode.IsControl) < 0
}

func parseMailbox(raw string) (*mail.Address, error) {
	if len(raw) > 512 || !headerValue(raw) {
		return nil, errors.New("invalid email address")
	}
	m, err := mail.ParseAddress(raw)
	if err != nil || !headerValue(m.Address) || !headerValue(m.Name) || len(m.Address) > 254 {
		return nil, errors.New("invalid email address")
	}
	return m, nil
}

func envelope(m *mail.Address) string {
	value := (&mail.Address{Address: m.Address}).String()
	return value[1 : len(value)-1]
}

func mailboxKey(m *mail.Address) string {
	at := strings.LastIndexByte(m.Address, '@')
	return m.Address[:at+1] + strings.ToLower(m.Address[at+1:])
}

func (s *smtpConfig) validate() error {
	s.Host = strings.TrimSpace(s.Host)
	if s.Host == "" || len(s.Host) > 253 || strings.IndexFunc(s.Host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:", r))
	}) >= 0 || strings.Contains(s.Host, ":") && net.ParseIP(s.Host) == nil {
		return errors.New("Enter an SMTP hostname or IP address without a scheme or port.")
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("SMTP port must be between 1 and 65535.")
	}
	if s.Encryption != "tls" && s.Encryption != "starttls" && s.Encryption != "none" {
		return errors.New("Choose STARTTLS, implicit TLS, or a trusted relay without TLS.")
	}
	if (s.Username == "") != (s.Password == "") || len(s.Username) > 512 || len(s.Password) > 2048 ||
		!headerValue(s.Username) || strings.ContainsRune(s.Password, 0) {
		return errors.New("Enter a valid SMTP username and password together, or leave both blank.")
	}
	if s.Encryption == "none" && s.Username != "" {
		return errors.New("SMTP credentials require TLS.")
	}
	from, err := parseMailbox(s.From)
	if err != nil || from.Name != "" || len(s.Name) > 160 || !headerValue(s.Name) {
		return errors.New("Enter a valid sender address and sender name.")
	}
	s.From = envelope(from)
	return nil
}

type smtpFailure struct {
	Status  string `json:"status"`
	Stage   string `json:"stage,omitempty"`
	Code    int    `json:"smtp_code,omitempty"`
	Message string `json:"error,omitempty"`
}

func failure(stage, description string, err error) smtpFailure {
	f := smtpFailure{Status: "failed", Stage: stage, Message: description}
	var reply *textproto.Error
	if errors.As(err, &reply) {
		f.Code = reply.Code
		f.Message += fmt.Sprintf(" SMTP status %d.", reply.Code)
	}
	return f
}

type smtpConnection struct {
	client *smtp.Client
	conn   net.Conn
	stop   func() bool
}

func (s smtpConnection) close() {
	s.stop()
	_ = s.conn.Close()
}

func openSMTP(ctx context.Context, cfg smtpConfig) (smtpConnection, smtpFailure) {
	return dialSMTP(ctx, cfg, &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12})
}

type mailDialer func(context.Context, string, string) (net.Conn, error)

func dialSMTP(ctx context.Context, cfg smtpConfig, tlsConfig *tls.Config) (smtpConnection, smtpFailure) {
	dial := net.Dialer{Timeout: 8 * time.Second}
	return connectSMTP(ctx, cfg, tlsConfig, dial.DialContext)
}

func (a *app) openSMTP(ctx context.Context, cfg smtpConfig) (smtpConnection, smtpFailure) {
	tlsConfig := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12, RootCAs: a.mailRoots}
	return connectSMTP(ctx, cfg, tlsConfig, a.dialMail)
}

func connectSMTP(ctx context.Context, cfg smtpConfig, tlsConfig *tls.Config, dial mailDialer) (smtpConnection, smtpFailure) {
	target := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	raw, err := dial(ctx, "tcp", target)
	if err != nil {
		return smtpConnection{}, failure("connect", "Check the SMTP hostname, port, firewall and outbound SMTP access.", err)
	}
	conn := smtpConnection{conn: raw, stop: context.AfterFunc(ctx, func() { raw.Close() })}
	bad := func(stage, message string, err error) (smtpConnection, smtpFailure) {
		conn.close()
		return smtpConnection{}, failure(stage, message, err)
	}
	deadline := time.Now().Add(20 * time.Second)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	_ = raw.SetDeadline(deadline)
	if cfg.Encryption == "tls" {
		secure := tls.Client(raw, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			return bad("tls", "Implicit TLS failed. Check the port, certificate and hostname.", err)
		}
		conn.conn = secure
	}
	conn.client, err = smtp.NewClient(conn.conn, cfg.Host)
	if err != nil {
		return bad("greeting", "The SMTP server did not accept the connection.", err)
	}
	if err = conn.client.Hello("localhost"); err != nil {
		return bad("greeting", "SMTP greeting failed.", err)
	}
	if cfg.Encryption == "starttls" {
		if ok, _ := conn.client.Extension("STARTTLS"); !ok {
			return bad("tls", "The SMTP server does not advertise STARTTLS on this port.", nil)
		}
		if err = conn.client.StartTLS(tlsConfig); err != nil {
			return bad("tls", "STARTTLS failed. Check the certificate, hostname and port.", err)
		}
	}
	if cfg.Username != "" {
		has, verbs := conn.client.Extension("AUTH")
		methods := strings.Fields(strings.ToUpper(verbs))
		var auth smtp.Auth
		switch {
		case has && slices.Contains(methods, "PLAIN"):
			auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		case has && slices.Contains(methods, "LOGIN"):
			auth = &loginAuth{user: cfg.Username, password: cfg.Password}
		case has && slices.Contains(methods, "CRAM-MD5"):
			auth = smtp.CRAMMD5Auth(cfg.Username, cfg.Password)
		default:
			return bad("auth", "The SMTP server must offer PLAIN, LOGIN or CRAM-MD5 after TLS.", nil)
		}
		if err = conn.client.Auth(auth); err != nil {
			return bad("auth", "SMTP authentication failed. Check the username, password and provider SMTP settings.", err)
		}
	}
	return conn, smtpFailure{}
}

type loginAuth struct {
	user, password string
	step           int
}

func (l *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("LOGIN requires TLS")
	}
	return "LOGIN", nil, nil
}

func (l *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	l.step++
	switch l.step {
	case 1:
		return []byte(l.user), nil
	case 2:
		return []byte(l.password), nil
	default:
		return nil, errors.New("unexpected LOGIN challenge")
	}
}

func nonASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0
}

func testSMTP(ctx context.Context, cfg smtpConfig) smtpFailure {
	conn, f := openSMTP(ctx, cfg)
	if f.Status != "" {
		return f
	}
	defer conn.close()
	if enabled, _ := conn.client.Extension("SMTPUTF8"); nonASCII(cfg.From) && !enabled {
		return failure("sender", "The sender address requires SMTPUTF8, which this server does not advertise.", nil)
	}
	if err := conn.client.Mail(cfg.From); err != nil {
		return failure("sender", "The SMTP server rejected the configured sender address.", err)
	}
	_ = conn.client.Reset()
	_ = conn.client.Quit()
	return smtpFailure{}
}

func (a *app) transmit(ctx context.Context, cfg smtpConfig, msg preparedEmail, mime []byte, result sendResult) sendResult {
	conn, f := a.openSMTP(ctx, cfg)
	if f.Status != "" {
		result.smtpFailure = f
		return result
	}
	defer conn.close()
	c := conn.client
	if enabled, _ := c.Extension("SMTPUTF8"); (msg.International || nonASCII(cfg.From)) && !enabled {
		result.smtpFailure = failure("envelope", "An address requires SMTPUTF8, which this server does not advertise.", nil)
		return result
	}
	if err := c.Mail(cfg.From); err != nil {
		result.smtpFailure = failure("sender", "SMTP rejected the configured sender address.", err)
		return result
	}
	accepted := 0
	for _, recipient := range msg.Recipients {
		if err := c.Rcpt(envelope(recipient.Address)); err != nil {
			var reply *textproto.Error
			if !errors.As(err, &reply) || reply.Code == 421 {
				result.smtpFailure = failure("recipients", "SMTP disconnected before accepting the message. Retry with the same idempotency key.", err)
				return result
			}
			result.Rejected = append(result.Rejected, rejectedRecipient{recipient.Field, recipient.Index, reply.Code})
			continue
		}
		accepted++
	}
	if accepted == 0 {
		result.smtpFailure = failure("recipients", "SMTP rejected every recipient. Check the per-recipient SMTP codes.", nil)
		return result
	}
	data, err := c.Data()
	if err != nil {
		result.smtpFailure = failure("data", "SMTP refused to start message transfer. Check provider policy and size limits.", err)
		return result
	}
	if _, err := data.Write(mime); err != nil {
		result.smtpFailure = failure("data", "Message upload was interrupted before completion.", err)
		return result
	}
	if err := data.Close(); err != nil {
		var reply *textproto.Error
		if errors.As(err, &reply) && reply.Code >= 400 && reply.Code <= 599 {
			result.smtpFailure = failure("data", "SMTP rejected the message. Check provider policy and size limits.", err)
		} else {
			result.smtpFailure = failure("data", "SMTP acceptance is unknown. Check the provider using the message ID before another attempt.", err)
			result.Status = "unknown"
		}
		return result
	}
	result.Status = "accepted"
	result.Stage = ""
	result.Message = ""
	result.Code = 250
	result.Accepted = accepted
	if len(result.Rejected) > 0 {
		result.Status = "partial"
		result.Message = "SMTP accepted the message for some recipients. Review the rejected recipients before retrying."
	}
	return result
}
