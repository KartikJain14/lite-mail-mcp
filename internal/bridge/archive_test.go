package bridge

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"
)

const fakeSentFolder = "Archive/Sent Messages"
const fakeLogin = "mailbox@example.test"
const fakePassword = "test-password"

func archiveTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"mail.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}, roots
}

type fakeSent struct {
	t        *testing.T
	mu       sync.Mutex
	messages map[string]string
	fail     string
	appends  int
	searches int
	lists    int
}

func (s *fakeSent) handle(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	reply := func(v string) { _, _ = io.WriteString(c, v+"\r\n") }
	reply("* OK fake IMAP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		tag, command, _ := strings.Cut(strings.TrimSuffix(line, "\r\n"), " ")
		switch {
		case command == "LOGIN "+imapQuote(fakeLogin)+" "+imapQuote(fakePassword):
			reply(tag + " OK logged in")
		case command == `LIST "" "*" RETURN (SPECIAL-USE)`:
			s.mu.Lock()
			s.lists++
			s.mu.Unlock()
			reply("* LIST (\\Sent) \"/\" {21}\r\n" + fakeSentFolder)
			reply(tag + " OK listed")
		case command == "EXAMINE "+imapQuote(fakeSentFolder):
			reply(tag + " OK [READ-ONLY] opened")
		case strings.HasPrefix(command, "UID SEARCH HEADER Message-ID "):
			id := strings.Trim(strings.TrimPrefix(command, "UID SEARCH HEADER Message-ID "), "\"")
			s.mu.Lock()
			s.searches++
			_, exists := s.messages[id]
			s.mu.Unlock()
			if exists {
				reply("* SEARCH 42")
			} else {
				reply("* SEARCH")
			}
			reply(tag + " OK searched")
		case strings.HasPrefix(command, "APPEND "+imapQuote(fakeSentFolder)+" (\\Seen) "):
			s.mu.Lock()
			s.appends++
			mode := s.fail
			s.mu.Unlock()
			if mode == "reject" {
				reply(tag + " NO quota")
				continue
			}
			before, literal, _ := strings.Cut(command, " {")
			var size int
			if _, err := fmt.Sscanf(literal, "%d}", &size); err != nil || size < 1 {
				s.t.Error("bad APPEND literal size")
				return
			}
			reply("+ send literal")
			data := make([]byte, size)
			if _, err := io.ReadFull(r, data); err != nil {
				return
			}
			if end, err := r.ReadString('\n'); err != nil || end != "\r\n" {
				s.t.Error("missing APPEND terminator")
				return
			}
			msg, err := mail.ReadMessage(strings.NewReader(string(data)))
			if err != nil {
				s.t.Error("invalid APPEND MIME")
				return
			}
			date, err := msg.Header.Date()
			if err != nil || !strings.HasSuffix(before, imapQuote(date.Format("02-Jan-2006 15:04:05 -0700"))) {
				s.t.Error("APPEND date differs from MIME Date")
			}
			id := msg.Header.Get("Message-ID")
			s.mu.Lock()
			if _, exists := s.messages[id]; exists {
				s.t.Error("duplicate APPEND")
			}
			s.messages[id] = string(data)
			s.mu.Unlock()
			if mode == "drop_reply" {
				return
			}
			reply(tag + " OK [APPENDUID 9 42] appended")
		default:
			s.t.Error("unexpected IMAP command")
			reply(tag + " BAD command")
		}
	}
}

func TestSentArchive(t *testing.T) {
	a, dir := fixture(t)
	tlsServer, roots := archiveTLS(t)
	a.mailRoots = roots
	a.imap = imapTarget{Port: 993}
	smtp := &smtpSink{auth: true}
	imap := &fakeSent{t: t, messages: map[string]string{}}
	var peers sync.WaitGroup
	t.Cleanup(peers.Wait)
	a.dialMail = func(_ context.Context, _, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		peers.Add(1)
		go func() {
			defer peers.Done()
			conn := tls.Server(server, tlsServer)
			switch addr {
			case "mail.example.test:465":
				smtp.handle(conn)
			case "mail.example.test:993":
				imap.handle(conn)
			default:
				t.Error("unexpected mail target")
				_ = conn.Close()
			}
		}()
		return client, nil
	}
	token := randomToken()
	if err := a.store.update(func(d *database) error {
		var err error
		d.SMTP, err = a.store.encrypt(smtpConfig{Host: "mail.example.test", Port: 465, Encryption: "tls",
			Username: fakeLogin, Password: fakePassword, From: "alias@example.test"})
		expiry := time.Now().Add(time.Hour).Unix()
		d.Grants["grant"] = grant{Client: "test-client", Resource: a.resourceURL(), Expires: expiry, Scope: scope}
		d.Access[digest(token)] = accessToken{Grant: "grant", Expires: expiry}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": "Bearer " + token}
	handler := a.routes()
	call := func(name, args string) map[string]any {
		t.Helper()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
		return mapBody(t, hit(handler, "POST", "/mcp", "application/json", body, headers), 200)["result"].(map[string]any)["structuredContent"].(map[string]any)
	}
	if got := hit(handler, "GET", "/api/status", "", "", nil); got.Code != 401 {
		t.Fatal("status endpoint allowed unauthenticated access")
	}
	for _, status := range []map[string]any{
		call("get_status", "{}"),
		mapBody(t, hit(handler, "GET", "/api/status", "", "", headers), 200),
	} {
		raw, _ := json.Marshal(status)
		if status["sender"] != "alias@example.test" || status["smtp_login"] != fakeLogin ||
			status["smtp"].(map[string]any)["status"] != "connected" || status["imap"].(map[string]any)["status"] != "connected" ||
			status["sent_archive"].(map[string]any)["folder"] != fakeSentFolder || strings.Contains(string(raw), fakePassword) {
			t.Fatalf("unexpected status: %s", raw)
		}
	}
	smtp.mu.Lock()
	sentCount := len(smtp.messages)
	smtp.mu.Unlock()
	imap.mu.Lock()
	readOnly := imap.searches == 0 && imap.appends == 0
	imap.mu.Unlock()
	if sentCount != 0 || !readOnly {
		t.Fatal("status performed a mail operation")
	}
	a.imap.Folder = fakeSentFolder
	override := call("get_status", "{}")["sent_archive"].(map[string]any)
	imap.mu.Lock()
	listCount := imap.lists
	imap.mu.Unlock()
	if override["status"] != "ready" || override["folder"] != fakeSentFolder || listCount != 2 {
		t.Fatal("explicit folder override did not bypass discovery")
	}
	a.imap.Folder = ""
	message := func(subject string) string {
		return fmt.Sprintf(`{"to":["reader@example.test"],"subject":%q,"text":"plain","html":"<b>body</b>","idempotency_key":%q}`, subject, subject)
	}
	check := func(result map[string]any, state string) {
		t.Helper()
		archive, _ := result["archive"].(map[string]any)
		if result["status"] != "accepted" || archive["status"] != state ||
			state == "archived" && (archive["folder"] != fakeSentFolder || archive["uid"] != float64(42)) {
			t.Fatalf("unexpected send result: %v", result)
		}
	}
	check(call("send_email", message("single")), "archived")
	imap.mu.Lock()
	imap.fail = "reject"
	imap.mu.Unlock()
	result := call("send_batch_emails", `{"messages":[`+message("batch1")+","+message("batch2")+`]}`)
	for _, row := range result["results"].([]any) {
		check(row.(map[string]any), "pending")
	}
	imap.mu.Lock()
	imap.fail = "drop_reply"
	imap.mu.Unlock()
	check(call("send_email", message("ambiguous-append")), "pending")
	duplicate := call("send_email", message("ambiguous-append"))
	if duplicate["duplicate"] != true {
		t.Fatal("pending archive did not suppress repeated send")
	}
	check(duplicate, "pending")

	if err := a.store.lock.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.lock.Close()
	a.store = reopened
	if err := a.store.update(func(d *database) error {
		if len(d.Archives) != 3 {
			t.Fatalf("restart recovered %d jobs, want 3", len(d.Archives))
		}
		for id, job := range d.Archives {
			job.Next = time.Time{}
			d.Archives[id] = job
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	imap.mu.Lock()
	imap.fail = ""
	imap.mu.Unlock()
	a.retryArchives(context.Background())
	a.retryArchives(context.Background())
	for _, subject := range []string{"batch1", "batch2", "ambiguous-append"} {
		got := call("send_email", message(subject))
		check(got, "archived")
		if got["duplicate"] != true {
			t.Fatal("archive retry did not preserve SMTP result")
		}
	}
	uncertain := call("send_email", message("uncertain"))
	if uncertain["status"] != "unknown" || uncertain["archive"].(map[string]any)["status"] != "awaiting_smtp" {
		t.Fatalf("uncertain SMTP result was eligible for archive: %v", uncertain)
	}
	a.retryArchives(context.Background())
	if got := call("send_email", message("uncertain")); got["duplicate"] != true {
		t.Fatal("uncertain SMTP result did not suppress retry")
	}
	smtp.mu.Lock()
	defer smtp.mu.Unlock()
	imap.mu.Lock()
	defer imap.mu.Unlock()
	if len(smtp.messages) != 5 || len(imap.messages) != 4 || imap.appends != 6 {
		t.Fatalf("SMTP writes=%d, archived=%d, APPEND attempts=%d", len(smtp.messages), len(imap.messages), imap.appends)
	}
	for _, raw := range smtp.messages[:4] {
		msg, err := mail.ReadMessage(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if msg.Header.Get("From") != "<alias@example.test>" || imap.messages[msg.Header.Get("Message-ID")] != raw {
			t.Fatal("IMAP did not receive the same MIME bytes SMTP accepted")
		}
	}
}
