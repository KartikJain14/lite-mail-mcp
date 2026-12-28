package bridge

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type attachment struct {
	Filename string `json:"filename"`
	MIMEType string `json:"mime_type"`
	Content  string `json:"content_base64"`
}

type email struct {
	To          []string     `json:"to"`
	CC          []string     `json:"cc,omitempty"`
	BCC         []string     `json:"bcc,omitempty"`
	ReplyTo     string       `json:"reply_to,omitempty"`
	Subject     *string      `json:"subject"`
	Text        string       `json:"text,omitempty"`
	HTML        string       `json:"html,omitempty"`
	Attachments []attachment `json:"attachments,omitempty"`
	Key         string       `json:"idempotency_key,omitempty"`
}

type recipient struct {
	Address *mail.Address
	Field   string
	Index   int
}

type preparedEmail struct {
	email
	Recipients    []recipient
	Reply         *mail.Address
	International bool
}

func prepareEmail(e email, maxAttachments int64) (preparedEmail, error) {
	msg := preparedEmail{email: e}
	if len(e.To)+len(e.CC)+len(e.BCC) == 0 || len(e.To)+len(e.CC)+len(e.BCC) > 100 {
		return msg, errors.New("provide 1 to 100 recipients across to, cc and bcc")
	}
	if e.Subject == nil || len(*e.Subject) > 500 || !headerValue(*e.Subject) {
		return msg, errors.New("subject is required and must be a single line of at most 500 UTF-8 bytes")
	}
	if e.Text == "" && e.HTML == "" {
		return msg, errors.New("provide a text or html body")
	}
	if len(e.Key) > 128 || !headerValue(e.Key) {
		return msg, errors.New("idempotency_key must be at most 128 UTF-8 bytes without control characters")
	}
	seen := map[string]bool{}
	for _, group := range []struct {
		field  string
		values []string
	}{{"to", e.To}, {"cc", e.CC}, {"bcc", e.BCC}} {
		for i, value := range group.values {
			addr, err := parseMailbox(value)
			if err != nil {
				return msg, fmt.Errorf("%s[%d] is not a valid email address", group.field, i)
			}
			key := mailboxKey(addr)
			if seen[key] {
				continue
			}
			seen[key] = true
			msg.Recipients = append(msg.Recipients, recipient{addr, group.field, i})
			msg.International = msg.International || nonASCII(addr.Address)
		}
	}
	if e.ReplyTo != "" {
		addr, err := parseMailbox(e.ReplyTo)
		if err != nil {
			return msg, errors.New("reply_to is not a valid email address")
		}
		msg.Reply = addr
		msg.International = msg.International || nonASCII(addr.Address)
	}
	if len(e.Attachments) > 20 {
		return msg, errors.New("a message can have at most 20 attachments")
	}
	var total int64
	for i, a := range e.Attachments {
		if a.Filename == "" || len(a.Filename) > 180 || !headerValue(a.Filename) ||
			strings.ContainsAny(a.Filename, "/\\") || a.Filename == "." || a.Filename == ".." {
			return msg, fmt.Errorf("attachments[%d].filename is invalid", i)
		}
		typ, params, err := mime.ParseMediaType(a.MIMEType)
		if err != nil || len(params) > 0 || len(typ) > 120 || !strings.Contains(typ, "/") ||
			strings.HasPrefix(typ, "multipart/") || strings.HasPrefix(typ, "message/") {
			return msg, fmt.Errorf("attachments[%d].mime_type must be a media type such as application/pdf", i)
		}
		count, err := io.Copy(io.Discard, base64.NewDecoder(base64.StdEncoding.Strict(), strings.NewReader(a.Content)))
		if err != nil {
			return msg, fmt.Errorf("attachments[%d].content_base64 is invalid", i)
		}
		total += count
		if total > maxAttachments {
			return msg, errors.New("decoded attachments exceed the configured per-message limit")
		}
	}
	return msg, nil
}

type mimeWriter struct {
	w   *bufio.Writer
	err error
}

func (m *mimeWriter) line(s string) {
	if m.err == nil {
		_, m.err = m.w.WriteString(s + "\r\n")
	}
}

func (m *mimeWriter) header(name, value string) {
	m.line(name + ": " + value)
}

func (m *mimeWriter) addresses(header, field string, msg preparedEmail) {
	var values []string
	for _, r := range msg.Recipients {
		if r.Field == field {
			values = append(values, foldWords(r.Address.String()))
		}
	}
	if len(values) > 0 {
		m.header(header, strings.Join(values, ",\r\n "))
	}
}

func encodedWords(v string) string {
	return mime.BEncoding.Encode("UTF-8", v)
}

func foldWords(s string) string {
	if strings.HasPrefix(s, "=?UTF-8?") || strings.HasPrefix(s, "=?utf-8?") {
		return strings.ReplaceAll(s, "?= =?", "?=\r\n =?")
	}
	return s
}

func writeEmail(w io.Writer, cfg smtpConfig, msg preparedEmail, id string, date time.Time) error {
	m := mimeWriter{w: bufio.NewWriter(w)}
	from, _ := parseMailbox(cfg.From)
	from.Name = cfg.Name
	m.header("From", foldWords(from.String()))
	m.addresses("To", "to", msg)
	m.addresses("Cc", "cc", msg)
	if msg.Reply != nil {
		m.header("Reply-To", foldWords(msg.Reply.String()))
	}
	m.header("Subject", foldWords(encodedWords(*msg.Subject)))
	m.header("Date", date.UTC().Format(time.RFC1123Z))
	m.header("Message-ID", id)
	m.header("MIME-Version", "1.0")
	if len(msg.Attachments) > 0 {
		mix := multipart.NewWriter(m.w)
		m.header("Content-Type", `multipart/mixed; boundary="`+mix.Boundary()+`"`)
		m.line("")
		if m.err != nil {
			return m.err
		}
		if err := writeBody(m.w, mix, msg); err != nil {
			return err
		}
		for _, a := range msg.Attachments {
			headers := textproto.MIMEHeader{}
			typ, _, _ := mime.ParseMediaType(a.MIMEType)
			headers.Set("Content-Type", typ)
			headers.Set("Content-Transfer-Encoding", "base64")
			headers.Set("Content-Disposition", attachmentDisposition(a.Filename))
			part, err := mix.CreatePart(headers)
			if err != nil {
				return err
			}
			dec := base64.NewDecoder(base64.StdEncoding, strings.NewReader(a.Content))
			if err = writeBase64(part, dec); err != nil {
				return err
			}
		}
		if err := mix.Close(); err != nil {
			return err
		}
	} else if msg.Text != "" && msg.HTML != "" {
		alt := multipart.NewWriter(m.w)
		m.header("Content-Type", `multipart/alternative; boundary="`+alt.Boundary()+`"`)
		m.line("")
		if m.err != nil {
			return m.err
		}
		if err := writeAlternative(alt, msg); err != nil {
			return err
		}
	} else {
		typ, body := bodyType(msg)
		m.header("Content-Type", typ)
		m.header("Content-Transfer-Encoding", "base64")
		m.line("")
		if m.err != nil {
			return m.err
		}
		if err := writeBase64(m.w, canonicalText(body)); err != nil {
			return err
		}
	}
	return m.w.Flush()
}

func attachmentDisposition(filename string) string {
	// RFC 2231 continuations keep long UTF-8 filenames within SMTP line limits.
	const chunk = 45
	literal := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if len(literal) <= 120 {
		return literal
	}
	var s strings.Builder
	s.WriteString("attachment")
	for i := 0; filename != ""; i++ {
		n := min(len(filename), chunk)
		for n < len(filename) && !utf8.RuneStart(filename[n]) {
			n--
		}
		part := filename[:n]
		filename = filename[n:]
		s.WriteString(";\r\n filename*" + strconv.Itoa(i) + "*=")
		if i == 0 {
			s.WriteString("utf-8''")
		}
		const hex = "0123456789ABCDEF"
		for j := 0; j < len(part); j++ {
			b := part[j]
			s.WriteByte('%')
			s.WriteByte(hex[b>>4])
			s.WriteByte(hex[b&15])
		}
	}
	return s.String()
}

func bodyType(msg preparedEmail) (string, string) {
	if msg.Text != "" {
		return "text/plain; charset=UTF-8", msg.Text
	}
	return "text/html; charset=UTF-8", msg.HTML
}

func writeBody(w io.Writer, mix *multipart.Writer, msg preparedEmail) error {
	if msg.Text != "" && msg.HTML != "" {
		alt := multipart.NewWriter(w)
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", `multipart/alternative; boundary="`+alt.Boundary()+`"`)
		if _, err := mix.CreatePart(h); err != nil {
			return err
		}
		return writeAlternative(alt, msg)
	}
	typ, body := bodyType(msg)
	return writeTextPart(mix, typ, body)
}

func writeAlternative(alt *multipart.Writer, msg preparedEmail) error {
	if err := writeTextPart(alt, "text/plain; charset=UTF-8", msg.Text); err != nil {
		return err
	}
	if err := writeTextPart(alt, "text/html; charset=UTF-8", msg.HTML); err != nil {
		return err
	}
	return alt.Close()
}

func writeTextPart(m *multipart.Writer, typ, body string) error {
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", typ)
	h.Set("Content-Transfer-Encoding", "base64")
	part, err := m.CreatePart(h)
	if err != nil {
		return err
	}
	return writeBase64(part, canonicalText(body))
}

func canonicalText(s string) io.Reader {
	return strings.NewReader(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"), "\n", "\r\n"))
}

func writeBase64(w io.Writer, r io.Reader) error {
	var in [57]byte
	var out [78]byte
	for {
		n, err := io.ReadFull(r, in[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if n > 0 {
			length := base64.StdEncoding.EncodedLen(n)
			base64.StdEncoding.Encode(out[:length], in[:n])
			out[length], out[length+1] = '\r', '\n'
			if _, err := w.Write(out[:length+2]); err != nil {
				return err
			}
		}
		if err != nil {
			return nil
		}
	}
}
