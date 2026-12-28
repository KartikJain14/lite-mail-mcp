package bridge

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSetupKey = "test-fixture-setup-key"

func fixture(t *testing.T) (*app, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.lock.Close() })
	a, err := newApp(s, "https://mail.example.test", digest(testSetupKey))
	if err != nil {
		t.Fatal(err)
	}
	return a, dir
}

func TestStartupRequiresSetupKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unused-data")
	t.Setenv("DATA_DIR", dir)
	for _, key := range []string{"", "   "} {
		t.Setenv("SETUP_KEY", key)
		if err := runServer(); !errors.Is(err, errSetupKeyRequired) {
			t.Fatalf("startup with an empty setup key returned %v", err)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup touched the data directory without a setup key: %v", err)
	}
}

type smtpSink struct {
	auth     bool
	address  *net.TCPAddr
	mu       sync.Mutex
	messages []string
}

func startSink(t *testing.T) *smtpSink {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sink := &smtpSink{address: ln.Addr().(*net.TCPAddr)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		defer wg.Wait()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); sink.handle(c) }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return sink
}

func (s *smtpSink) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	input := bufio.NewReader(c)
	reply := func(v string) { _, _ = fmt.Fprint(c, v+"\r\n") }
	reply("220 smtp.test")
	for {
		line, err := input.ReadString('\n')
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "EHLO "):
			if s.auth {
				reply("250-smtp.test\r\n250-SMTPUTF8\r\n250 AUTH PLAIN")
			} else {
				reply("250-smtp.test\r\n250 SMTPUTF8")
			}
		case s.auth && strings.HasPrefix(line, "AUTH PLAIN "):
			expected := base64.StdEncoding.EncodeToString([]byte("\x00" + fakeLogin + "\x00" + fakePassword))
			if strings.TrimSpace(strings.TrimPrefix(line, "AUTH PLAIN ")) != expected {
				reply("535 wrong credentials")
			} else {
				reply("235 authenticated")
			}
		case strings.HasPrefix(line, "MAIL FROM:"):
			reply("250 sender accepted")
		case strings.HasPrefix(line, "RCPT TO:<reject@"):
			reply("550 recipient rejected")
		case strings.HasPrefix(line, "RCPT TO:"):
			reply("250 recipient accepted")
		case strings.HasPrefix(line, "DATA"):
			reply("354 go ahead")
			var raw strings.Builder
			for {
				line, err = input.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				raw.WriteString(line)
			}
			s.mu.Lock()
			s.messages = append(s.messages, raw.String())
			s.mu.Unlock()
			if strings.Contains(raw.String(), "Subject: uncertain") {
				return
			}
			reply("250 queued")
		case strings.HasPrefix(line, "RSET"):
			reply("250 reset")
		case strings.HasPrefix(line, "QUIT"):
			reply("221 bye")
			return
		default:
			reply("500 unrecognized command")
		}
	}
}

func hit(h http.Handler, method, path, contentType, body string, fields map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://mail.example.test"+path, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for k, v := range fields {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func mapBody(t *testing.T, w *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func field(t *testing.T, html, pattern string) string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(html)
	if len(match) != 2 {
		t.Fatalf("field not rendered: %s", pattern)
	}
	return match[1]
}

func browserFields(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	if w.Code != 200 || len(w.Result().Cookies()) == 0 {
		t.Fatalf("browser session missing: %d", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("weak browser cookie")
	}
	return map[string]string{"Cookie": cookie.Name + "=" + cookie.Value, "Origin": "https://mail.example.test",
		"X-CSRF-Token": field(t, w.Body.String(), `name="csrf-token" content="([^"]+)"`)}
}

func formCall(h http.Handler, path string, v url.Values, headers map[string]string) *httptest.ResponseRecorder {
	return hit(h, "POST", path, "application/x-www-form-urlencoded", v.Encode(), headers)
}

func TestSetupOAuthSendAndRevoke(t *testing.T) {
	for _, tc := range []struct {
		name, authMethod string
		methods          []string
	}{
		{name: "dynamic_registration"},
		{name: "cimd_public", authMethod: "none"},
		{name: "cimd_multiple_methods", authMethod: "private_key_jwt", methods: []string{"none", "private_key_jwt"}},
	} {
		t.Run(tc.name, func(t *testing.T) { testSetupOAuthSendAndRevoke(t, tc.authMethod, tc.methods) })
	}
}

func testSetupOAuthSendAndRevoke(t *testing.T, authMethod string, methods []string) {
	a, dir := fixture(t)
	h := a.routes()
	sink := startSink(t)

	unauth := hit(h, "GET", "/mcp", "", "", nil)
	if unauth.Code != 401 || !strings.Contains(unauth.Header().Get("WWW-Authenticate"), "oauth-protected-resource/mcp") {
		t.Fatal("OAuth challenge missing")
	}
	resource := mapBody(t, hit(h, "GET", "/.well-known/oauth-protected-resource/mcp", "", "", nil), 200)
	meta := mapBody(t, hit(h, "GET", "/.well-known/oauth-authorization-server", "", "", nil), 200)
	if resource["resource"] != a.resourceURL() || meta["issuer"] != a.base {
		t.Fatal("discovery URLs mismatch")
	}
	const redirect = "https://client.example.test/callback"
	const extensionGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	client := clientMetadata{
		ID: "https://client.example.test/metadata.json", Name: "Example Client", Redirects: []string{redirect},
		Method: authMethod, Methods: methods, Grants: []string{"authorization_code", "refresh_token", extensionGrant},
		Responses: []string{"code"},
	}
	clientID := client.ID
	if authMethod == "" {
		client.ID = ""
		client.Method = "none"
		raw, err := json.Marshal(client)
		if err != nil {
			t.Fatal(err)
		}
		registered := mapBody(t, hit(h, "POST", "/oauth/register", "application/json", string(raw), nil), 201)
		clientID = registered["client_id"].(string)
		if grants := registered["grant_types"].([]any); len(grants) != 2 {
			t.Fatalf("registration echoed unsupported grants: %v", grants)
		}
	} else {
		raw, err := json.Marshal(client)
		if err != nil {
			t.Fatal(err)
		}
		a.cimd.client.Transport = transportFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})
	}
	verifier := randomToken()
	query := url.Values{"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {redirect},
		"code_challenge_method": {"S256"}, "code_challenge": {digest(verifier)}, "state": {"state-example"}, "resource": {a.resourceURL()}}
	query.Set("redirect_uri", redirect+"/other")
	if bad := hit(h, "GET", "/oauth/authorize?"+query.Encode(), "", "", nil); bad.Code != 400 || bad.Header().Get("Location") != "" {
		t.Fatal("unregistered callback accepted")
	}
	query.Set("redirect_uri", redirect)
	path := "/oauth/authorize?" + query.Encode()

	setup := hit(h, "GET", path, "", "", nil)
	if !strings.Contains(setup.Body.String(), "Set up Lite Mail") {
		t.Fatalf("first OAuth connection did not render setup: %d %s", setup.Code, setup.Body.String())
	}
	browser := browserFields(t, setup)
	cfg := smtpConfig{Host: "127.0.0.1", Port: sink.address.Port, From: "sender@example.test", Name: "Léa", Encryption: "none"}
	submission := smtpSubmission{Config: cfg, SetupKey: "wrong-setup-key", AdminPassword: "correct-horse-demo"}
	api := func(path string, body any, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		return hit(h, "POST", path, "application/json", string(b), headers)
	}
	if got := api("/api/smtp/test", submission, browser); got.Code != 403 {
		t.Fatalf("unclaimed instance allowed SMTP access: %d", got.Code)
	}
	submission.SetupKey = testSetupKey
	receipt := mapBody(t, api("/api/smtp/test", submission, browser), 200)["receipt"].(string)
	if got := api("/api/smtp/save", submission, browser); got.Code != 400 {
		t.Fatalf("untested setup saved: %d", got.Code)
	}
	submission.Receipt = receipt
	if got := api("/api/smtp/save", submission, nil); got.Code != 403 {
		t.Fatalf("CSRF check missing: %d", got.Code)
	}
	saved := api("/api/smtp/save", submission, browser)
	if saved.Code != 204 {
		t.Fatalf("setup failed: %d %s", saved.Code, saved.Body.String())
	}
	cookie := saved.Result().Cookies()[0]
	browser["Cookie"] = cookie.Name + "=" + cookie.Value
	consent := hit(h, "GET", path, "", "", browser)
	if consent.Code != 200 || !strings.Contains(consent.Body.String(), "Authorize connection") {
		t.Fatal("consent missing")
	}
	if !strings.Contains(consent.Header().Get("Content-Security-Policy"), "https://client.example.test") {
		t.Fatal("CSP prevents OAuth callback")
	}
	if consent.Header().Get("Referrer-Policy") != "strict-origin" {
		t.Fatal("consent page must preserve the form POST Origin without sending the authorization query")
	}
	csrf := field(t, consent.Body.String(), `name="csrf" value="([^"]+)"`)
	transaction := field(t, consent.Body.String(), `name="transaction" value="([^"]+)"`)
	approval := url.Values{"csrf": {csrf}, "transaction": {transaction}, "decision": {"allow"}}
	for _, origin := range []string{"null", "https://unrelated.example.test"} {
		if bad := formCall(h, "/oauth/authorize", approval, map[string]string{"Cookie": browser["Cookie"], "Origin": origin}); bad.Code != 403 {
			t.Fatalf("consent accepted a foreign origin %q: %d", origin, bad.Code)
		}
	}
	callback := formCall(h, "/oauth/authorize", approval, browser)
	if callback.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("OAuth callback must not send a referrer")
	}
	location, err := url.Parse(callback.Header().Get("Location"))
	if err != nil || callback.Code != 303 || location.Host != "client.example.test" {
		t.Fatalf("invalid callback %d %s", callback.Code, location)
	}
	q := location.Query()
	if q.Get("iss") != a.base || q.Get("state") != "state-example" || q.Get("code") == "" {
		t.Fatal("callback parameters missing")
	}
	tokenForm := url.Values{"client_id": {clientID}, "grant_type": {"authorization_code"}, "code": {q.Get("code")},
		"redirect_uri": {redirect}, "code_verifier": {randomToken()}, "resource": {a.resourceURL()}}
	if unsupported := mapBody(t, formCall(h, "/oauth/token", url.Values{"client_id": {clientID}, "grant_type": {extensionGrant}}, nil), 400); unsupported["error"] != "unsupported_grant_type" {
		t.Fatalf("unexpected result for unsupported grant: %v", unsupported)
	}
	mapBody(t, formCall(h, "/oauth/token", tokenForm, nil), 400)
	tokenForm.Set("code_verifier", verifier)
	tokenForm.Set("resource", a.base+"/another")
	mapBody(t, formCall(h, "/oauth/token", tokenForm, nil), 400)
	tokenForm.Set("resource", a.resourceURL())
	tokens := mapBody(t, formCall(h, "/oauth/token", tokenForm, nil), 200)
	mapBody(t, formCall(h, "/oauth/token", tokenForm, nil), 400)
	if retry := formCall(h, "/oauth/authorize", approval, browser); !strings.Contains(retry.Header().Get("Location"), "error=access_denied") {
		t.Fatal("consent was replayable")
	}
	bearer := map[string]string{"Authorization": "Bearer " + tokens["access_token"].(string)}
	if got := hit(h, "POST", "/mcp", "application/json", `{}`, map[string]string{"Origin": "https://other.test", "Authorization": bearer["Authorization"]}); got.Code != 403 {
		t.Fatal("untrusted origin was accepted")
	}

	legacy := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"Test","version":"1"}}}`
	mapBody(t, hit(h, "POST", "/mcp", "application/json", legacy, bearer), 200)
	notification := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	if got := hit(h, "POST", "/mcp", "application/json", notification, bearer); got.Code != 202 || got.Body.Len() != 0 {
		t.Fatal("legacy notification response mismatch")
	}
	headers := map[string]string{"Authorization": bearer["Authorization"], "MCP-Protocol-Version": modernVersion, "Mcp-Method": "server/discover", "Accept": "application/json, text/event-stream"}
	discover := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	discovered := mapBody(t, hit(h, "POST", "/mcp", "application/json", discover, headers), 200)["result"].(map[string]any)
	if discovered["resultType"] != "complete" || discovered["_meta"] == nil {
		t.Fatal("modern discovery metadata missing")
	}
	headers["Mcp-Method"] = "tools/list"
	mapBody(t, hit(h, "POST", "/mcp", "application/json", discover, headers), 400)
	list := mapBody(t, hit(h, "POST", "/mcp", "application/json", strings.Replace(discover, "server/discover", "tools/list", 1), headers), 200)["result"].(map[string]any)
	if len(list["tools"].([]any)) != 3 {
		t.Fatal("wrong tools exposed")
	}
	var foundStatus bool
	for _, entry := range list["tools"].([]any) {
		tool := entry.(map[string]any)
		if tool["name"] == "get_status" {
			foundStatus = true
			input := tool["inputSchema"].(map[string]any)
			if tool["annotations"].(map[string]any)["readOnlyHint"] != true ||
				len(input["properties"].(map[string]any)) != 0 || input["additionalProperties"] != false || tool["outputSchema"] == nil {
				t.Fatal("get_status tool schema or annotation is missing")
			}
		}
	}
	if !foundStatus {
		t.Fatal("get_status is missing from tools/list")
	}

	send := func(name, args string) map[string]any {
		rpc := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
		return mapBody(t, hit(h, "POST", "/mcp", "application/json", rpc, bearer), 200)["result"].(map[string]any)["structuredContent"].(map[string]any)
	}
	const first = `{"to":["reader@example.test","reject@example.test"],"bcc":["hidden@example.test"],"reply_to":"reply@example.test","subject":"こんにちは","text":"plain body","html":"<b>HTML</b>","attachments":[{"filename":"résumé.txt","mime_type":"text/plain","content_base64":"aGVsbG8="}],"idempotency_key":"personalized-1"}`
	batch := send("send_batch_emails", `{"messages":[`+first+`,{"to":["other@example.test"],"subject":"second","text":"Personalized"},{"to":["bad"],"subject":"invalid","text":"invalid"}]}`)
	rows := batch["results"].([]any)
	if rows[0].(map[string]any)["status"] != "partial" || rows[1].(map[string]any)["status"] != "accepted" || rows[2].(map[string]any)["stage"] != "validation" {
		t.Fatalf("incorrect batch results: %+v", rows)
	}
	duplicate := send("send_email", first)
	if duplicate["duplicate"] != true || duplicate["message_id"] != rows[0].(map[string]any)["message_id"] {
		t.Fatal("duplicate did not return prior result")
	}
	conflict := send("send_email", strings.Replace(first, "plain body", "changed", 1))
	if conflict["stage"] != "idempotency" {
		t.Fatal("idempotency key collision was not rejected")
	}
	uncertain := send("send_email", `{"to":["reader@example.test"],"subject":"uncertain","text":"Body","idempotency_key":"unknown"}`)
	if uncertain["status"] != "unknown" {
		t.Fatalf("uncertain SMTP result: %+v", uncertain)
	}
	if got := send("send_email", `{"to":["reader@example.test"],"subject":"uncertain","text":"Body","idempotency_key":"unknown"}`); got["duplicate"] != true {
		t.Fatal("uncertain SMTP delivery was not suppressed")
	}
	sink.mu.Lock()
	messages := append([]string(nil), sink.messages...)
	sink.mu.Unlock()
	if len(messages) != 3 {
		t.Fatalf("SMTP saw %d sends", len(messages))
	}
	var mimeMail *mail.Message
	for _, message := range messages {
		if strings.Contains(message, "multipart/mixed") {
			mimeMail, err = mail.ReadMessage(strings.NewReader(message))
		}
	}
	if err != nil || mimeMail == nil || mimeMail.Header.Get("Bcc") != "" || mimeMail.Header.Get("Reply-To") == "" {
		t.Fatal("incorrect MIME headers")
	}
	data, _ := io.ReadAll(mimeMail.Body)
	if !bytes.Contains(data, []byte("multipart/alternative")) || !bytes.Contains(data, []byte("aGVsbG8=")) || !bytes.Contains(data, []byte("filename*=")) {
		t.Fatal("multipart email or attachment missing")
	}
	disk, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || bytes.Contains(disk, []byte("plain body")) || bytes.Contains(disk, []byte("hidden@example.test")) || bytes.Contains(disk, []byte(tokens["access_token"].(string))) || bytes.Contains(disk, []byte(submission.AdminPassword)) {
		t.Fatal("sensitive content persisted in plaintext")
	}

	if err = a.store.lock.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.lock.Close()
	a.store = reopened
	if got := send("send_email", first); got["duplicate"] != true {
		t.Fatal("duplicate protection did not survive a restart")
	}
	refreshForm := url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}
	renewed := mapBody(t, formCall(h, "/oauth/token", refreshForm, nil), 200)
	bearer["Authorization"] = "Bearer " + renewed["access_token"].(string)
	mapBody(t, formCall(h, "/oauth/token", refreshForm, nil), 400)
	if hit(h, "POST", "/mcp", "application/json", legacy, bearer).Code != 401 {
		t.Fatal("refresh replay did not revoke the grant")
	}
}
