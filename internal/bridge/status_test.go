package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMCPStatus(t *testing.T) {
	const (
		sender       = "alias@example.test"
		serverDetail = "private-server-reply " + fakeLogin + " " + fakePassword
		prefix       = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_status"`
		call         = prefix + "}}"
	)
	for _, tc := range []struct {
		name, smtpFailure, imapFailure, folder, wantError string
		configured, anonymous                             bool
		wantStatus                                        string
		smtpOK, imapOK                                    bool
	}{
		{name: "discovery", configured: true, wantStatus: "ok", smtpOK: true, imapOK: true},
		{name: "configured folder", configured: true, folder: fakeSentFolder, wantStatus: "ok", smtpOK: true, imapOK: true},
		{name: "authentication and folder failures", configured: true, smtpFailure: "auth", imapFailure: "examine", folder: fakeSentFolder,
			wantStatus: "failed", imapOK: true, wantError: "SMTP authentication failed"},
		{name: "SMTP connection failure", configured: true, smtpFailure: "connect", wantStatus: "failed", imapOK: true,
			wantError: "Check the SMTP hostname"},
		{name: "IMAP authentication failure", configured: true, imapFailure: "auth",
			wantStatus: "failed", smtpOK: true, wantError: "IMAP authentication failed"},
		{name: "anonymous relay", configured: true, anonymous: true, wantStatus: "ok", smtpOK: true},
		{name: "unconfigured", wantStatus: "unconfigured", wantError: "Configure SMTP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := fixture(t)
			tlsConfig, roots := archiveTLS(t)
			a.mailRoots = roots
			a.imap = imapTarget{Port: 993, Folder: tc.folder}
			token := randomToken()
			cfg := smtpConfig{Host: "mail.example.test", Port: 465, Encryption: "tls", From: sender}
			if !tc.anonymous {
				cfg.Username, cfg.Password = fakeLogin, fakePassword
			}
			if err := a.store.update(func(d *database) error {
				expiry := time.Now().Add(time.Hour).Unix()
				d.Grants["grant"] = grant{Client: "test-client", Resource: a.resourceURL(), Expires: expiry, Scope: scope}
				d.Access[digest(token)] = accessToken{Grant: "grant", Expires: expiry}
				if !tc.configured {
					return nil
				}
				var err error
				d.SMTP, err = a.store.encrypt(cfg)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			type exchange struct{ command, reply string }
			smtp := []exchange{{"", "220 mock SMTP"}, {"EHLO localhost", "250-mock\r\n250 AUTH PLAIN"}}
			if !tc.anonymous {
				auth := "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+fakeLogin+"\x00"+fakePassword))
				if tc.smtpFailure == "auth" {
					smtp = append(smtp, exchange{auth, "535 " + serverDetail}, exchange{"*", "501 canceled"}, exchange{"QUIT", "221 bye"})
				} else {
					smtp = append(smtp, exchange{auth, "235 authenticated"})
				}
			}
			imap := []exchange{{"", "* OK mock IMAP"}}
			login := "A1 LOGIN " + imapQuote(fakeLogin) + " " + imapQuote(fakePassword)
			if tc.imapFailure == "auth" {
				imap = append(imap, exchange{login, "A1 NO " + serverDetail})
			} else {
				imap = append(imap, exchange{login, "A1 OK authenticated"})
				tag := "A2"
				if tc.folder == "" {
					imap = append(imap, exchange{`A2 LIST "" "*" RETURN (SPECIAL-USE)`, "* LIST (\\Sent) \"/\" " + imapQuote(fakeSentFolder) + "\r\nA2 OK listed"})
					tag = "A3"
				}
				reply := "* 42 EXISTS\r\n" + tag + " OK [READ-ONLY] opened"
				if tc.imapFailure == "examine" {
					reply = tag + " NO " + serverDetail
				}
				imap = append(imap, exchange{tag + " EXAMINE " + imapQuote(fakeSentFolder), reply})
			}
			var peers sync.WaitGroup
			t.Cleanup(peers.Wait)
			dials := 0
			a.dialMail = func(_ context.Context, _, addr string) (net.Conn, error) {
				dials++
				var script []exchange
				switch addr {
				case "mail.example.test:465":
					if tc.smtpFailure == "connect" {
						return nil, errors.New(serverDetail)
					}
					script = smtp
				case "mail.example.test:993":
					script = imap
				default:
					t.Fatalf("unexpected mock address %q", addr)
				}
				client, server := net.Pipe()
				peers.Add(1)
				go func() {
					defer peers.Done()
					_ = server.SetDeadline(time.Now().Add(2 * time.Second))
					conn := tls.Server(server, tlsConfig)
					defer conn.Close()
					r := bufio.NewReader(conn)
					for _, step := range script {
						if step.command != "" {
							line, err := r.ReadString('\n')
							if err != nil || line != step.command+"\r\n" {
								t.Error("missing or unexpected mail protocol command")
								return
							}
						}
						if _, err := io.WriteString(conn, step.reply+"\r\n"); err != nil {
							t.Error("could not write mock server reply")
							return
						}
					}
					if line, _ := r.ReadString('\n'); line != "" {
						t.Error("status check issued an extra mail protocol command")
					}
				}()
				return client, nil
			}
			handler := a.routes()
			headers := map[string]string{"Authorization": "Bearer " + token}
			if got := hit(handler, "POST", "/mcp", "application/json", call, nil); got.Code != 401 {
				t.Fatal("get_status allowed unauthenticated access")
			}
			bad := mapBody(t, hit(handler, "POST", "/mcp", "application/json", prefix+`,"arguments":{"probe":true}}}`, headers), 200)
			if bad["result"].(map[string]any)["isError"] != true || dials != 0 {
				t.Fatal("unauthenticated call or call with arguments started a probe")
			}

			request := call
			if tc.folder != "" {
				request = prefix + `,"arguments":{}}}`
			}
			rec := hit(handler, "POST", "/mcp", "application/json", request, headers)
			result := mapBody(t, rec, 200)["result"].(map[string]any)
			data := result["structuredContent"].(map[string]any)
			wantSender, wantFolder, wantDials := "", tc.folder, 0
			archiveEnabled := tc.configured && !tc.anonymous
			if tc.configured {
				wantSender, wantDials = sender, 1
			}
			if archiveEnabled {
				wantDials++
			}
			if tc.imapOK {
				wantFolder = fakeSentFolder
			}
			if data["status"] != tc.wantStatus || data["configured_sender"] != wantSender ||
				data["smtp_connected"] != tc.smtpOK || data["imap_connected"] != tc.imapOK ||
				data["sent_archive_enabled"] != archiveEnabled || data["sent_folder"] != wantFolder ||
				result["isError"] != (tc.wantStatus != "ok") || dials != wantDials {
				t.Fatalf("unexpected status check result: %v, dials: %d", data, dials)
			}
			fields := 7
			if tc.wantError != "" {
				fields++
				message, _ := data["error"].(string)
				if !strings.Contains(message, tc.wantError) || tc.imapFailure == "examine" && !strings.Contains(message, "Sent folder") {
					t.Fatal("missing sanitized failure explanation")
				}
			}
			if len(data) != fields {
				t.Fatal("unexpected status fields")
			}
			stamp, _ := data["checked_at"].(string)
			if _, err := time.Parse(time.RFC3339, stamp); err != nil || !strings.HasSuffix(stamp, "Z") {
				t.Fatal("checked_at must be an RFC3339 UTC timestamp")
			}
			for _, secret := range []string{fakeLogin, fakePassword, token, "private-server-reply", "42 EXISTS"} {
				if strings.Contains(rec.Body.String(), secret) {
					t.Fatal("status leaked private data")
				}
			}
			content := result["content"].([]any)[0].(map[string]any)["text"].(string)
			var reported map[string]any
			if json.Unmarshal([]byte(content), &reported) != nil || !reflect.DeepEqual(reported, data) {
				t.Fatal("text and structured output differ")
			}
		})
	}
}
