package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

var errIMAP = errors.New("IMAP command failed")

type imapTarget struct {
	Host, User, Folder string
	Port               int
}

func (a *app) imapTarget(cfg smtpConfig) imapTarget {
	target := a.imap
	target.User = cfg.Username
	if target.Host == "" {
		target.Host = cfg.Host
	}
	return target
}

type imapConn struct {
	net.Conn
	reader *bufio.Reader
	stop   func() bool
	tag    int
}

func (c *imapConn) close() {
	c.stop()
	_ = c.Conn.Close()
}

func imapQuote(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

func (a *app) openIMAP(ctx context.Context, target imapTarget, password string) (*imapConn, string) {
	raw, err := a.dialMail(ctx, "tcp", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)))
	if err != nil {
		return nil, "connect"
	}
	deadline := time.Now().Add(10 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	_ = raw.SetDeadline(deadline)
	secure := tls.Client(raw, &tls.Config{ServerName: target.Host, MinVersion: tls.VersionTLS12, RootCAs: a.mailRoots})
	c := &imapConn{Conn: secure, reader: bufio.NewReaderSize(secure, 64<<10), stop: context.AfterFunc(ctx, func() { raw.Close() })}
	if err := secure.HandshakeContext(ctx); err != nil {
		c.close()
		return nil, "tls"
	}
	greeting, err := c.line()
	if err != nil || !strings.HasPrefix(strings.ToUpper(greeting)+" ", "* OK ") {
		c.close()
		return nil, "greeting"
	}
	if !headerValue(password) {
		c.close()
		return nil, "auth"
	}
	if _, err := c.run("LOGIN "+imapQuote(target.User)+" "+imapQuote(password), nil, nil); err != nil {
		c.close()
		return nil, "auth"
	}
	return c, ""
}

func (c *imapConn) line() (string, error) {
	raw, err := c.reader.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if len(raw) < 2 || raw[len(raw)-2] != '\r' {
		return "", errIMAP
	}
	return string(raw[:len(raw)-2]), nil
}

func (c *imapConn) run(command string, literal []byte, untagged func(string) error) (string, error) {
	c.tag++
	tag := fmt.Sprintf("A%d", c.tag)
	if _, err := io.WriteString(c.Conn, tag+" "+command+"\r\n"); err != nil {
		return "", err
	}
	for {
		line, err := c.line()
		if err != nil {
			return "", err
		}
		switch {
		case strings.HasPrefix(line, tag+" "):
			response := line[len(tag)+1:]
			if strings.HasPrefix(strings.ToUpper(response)+" ", "OK ") && literal == nil {
				return response, nil
			}
			return "", errIMAP
		case line == "+" || strings.HasPrefix(line, "+ "):
			if literal == nil {
				return "", errIMAP
			}
			if _, err := c.Write(literal); err != nil {
				return "", err
			}
			if _, err := io.WriteString(c.Conn, "\r\n"); err != nil {
				return "", err
			}
			literal = nil
		case strings.HasPrefix(strings.ToUpper(line)+" ", "* BYE "):
			return "", errIMAP
		case strings.HasPrefix(line, "* ") && untagged != nil:
			if err := untagged(line); err != nil {
				return "", err
			}
		}
	}
}

func (c *imapConn) listMailbox(value string) (string, error) {
	// The mailbox astring may be an atom, quoted string, or literal.
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errIMAP
	}
	if value[0] == '{' && strings.HasSuffix(value, "}") {
		size, err := strconv.Atoi(value[1 : len(value)-1])
		if err != nil || size < 1 || size > 4096 {
			return "", errIMAP
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(c.reader, data); err != nil {
			return "", err
		}
		_, err = c.line()
		return string(data), err
	}
	if value[0] != '"' {
		return strings.Fields(value)[0], nil
	}
	var name strings.Builder
	for i := 1; i < len(value); i++ {
		if value[i] == '"' {
			return name.String(), nil
		}
		if value[i] == '\\' {
			i++
			if i == len(value) {
				break
			}
		}
		name.WriteByte(value[i])
	}
	return "", errIMAP
}

func (c *imapConn) sentFolder(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	command := `LIST "" "*" RETURN (SPECIAL-USE)`
	var folder string
	var ambiguous bool
	list := func(line string) error {
		lineUpper := strings.ToUpper(line)
		if !strings.HasPrefix(lineUpper, "* LIST (") {
			return nil
		}
		end := strings.Index(line, ")")
		if end < 8 {
			return errIMAP
		}
		// The delimiter is NIL or one quoted character, possibly escaped.
		rest := strings.TrimSpace(line[end+1:])
		switch {
		case strings.HasPrefix(strings.ToUpper(rest), "NIL "):
			rest = rest[4:]
		case len(rest) >= 3 && rest[0] == '"':
			closing := 2
			if rest[1] == '\\' {
				closing++
			}
			if len(rest) <= closing || rest[closing] != '"' {
				return errIMAP
			}
			rest = rest[closing+1:]
		default:
			return errIMAP
		}
		name, err := c.listMailbox(rest)
		if err != nil || !headerValue(name) || name == "" {
			return errIMAP
		}
		flags := " " + strings.Join(strings.Fields(lineUpper[8:end]), " ") + " "
		if strings.Contains(flags, ` \SENT `) && !strings.Contains(flags, ` \NOSELECT `) && !strings.Contains(flags, ` \NONEXISTENT `) {
			ambiguous = ambiguous || folder != "" && folder != name
			folder = name
		}
		return nil
	}
	_, err := c.run(command, nil, list)
	if err != nil || folder == "" {
		folder, ambiguous = "", false
		_, err = c.run(`LIST "" "*"`, nil, list)
	}
	if err != nil || folder == "" || ambiguous {
		return "", errIMAP
	}
	return folder, nil
}

func (c *imapConn) findMessage(id string) (uint32, error) {
	var found uint32
	seen := false
	_, err := c.run("UID SEARCH HEADER Message-ID "+imapQuote(id), nil, func(line string) error {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[1], "SEARCH") {
			seen = true
			for _, value := range fields[2:] {
				uid, err := strconv.ParseUint(value, 10, 32)
				if err != nil || uid == 0 {
					return errIMAP
				}
				if found == 0 {
					found = uint32(uid)
				}
			}
		}
		return nil
	})
	if err == nil && !seen {
		err = errIMAP
	}
	return found, err
}

func (c *imapConn) append(folder string, date time.Time, mime []byte) (uint32, error) {
	command := fmt.Sprintf("APPEND %s (\\Seen) %s {%d}", imapQuote(folder),
		imapQuote(date.UTC().Format("02-Jan-2006 15:04:05 -0700")), len(mime))
	response, err := c.run(command, mime, nil)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(strings.SplitN(response, "]", 2)[0])
	if len(fields) == 4 && strings.EqualFold(fields[1], "[APPENDUID") {
		uid, _ := strconv.ParseUint(fields[3], 10, 32)
		return uint32(uid), nil
	}
	return 0, nil
}
