package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSMTPTLSAndAuthentication(t *testing.T) {
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer certServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	for _, mode := range []string{"starttls", "tls"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			received := make(chan string, 1)
			serverTLS := &tls.Config{Certificates: certServer.TLS.Certificates, MinVersion: tls.VersionTLS12}
			go func() {
				raw, err := listener.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				var conn net.Conn = raw
				if mode == "tls" {
					conn = tls.Server(raw, serverTLS)
				}
				reader := bufio.NewReader(conn)
				fmt.Fprint(conn, "220 localhost\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					_, encrypted := conn.(*tls.Conn)
					switch {
					case strings.HasPrefix(line, "EHLO ") && encrypted:
						fmt.Fprint(conn, "250-localhost\r\n250 AUTH PLAIN\r\n")
					case strings.HasPrefix(line, "EHLO "):
						fmt.Fprint(conn, "250-localhost\r\n250 STARTTLS\r\n")
					case line == "STARTTLS\r\n" && !encrypted:
						fmt.Fprint(conn, "220 proceed\r\n")
						conn = tls.Server(raw, serverTLS)
						reader.Reset(conn)
					case strings.HasPrefix(line, "AUTH PLAIN ") && encrypted:
						raw := strings.TrimSpace(strings.TrimPrefix(line, "AUTH PLAIN "))
						decoded, _ := base64.StdEncoding.DecodeString(raw)
						received <- string(decoded)
						fmt.Fprint(conn, "235 success\r\n")
					case line == "QUIT\r\n":
						fmt.Fprint(conn, "221 bye\r\n")
						return
					default:
						fmt.Fprint(conn, "500 invalid\r\n")
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := smtpConfig{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "smtp-user", Password: "smtp-password", Encryption: mode}
			conn, failure := dialSMTP(ctx, cfg, &tls.Config{ServerName: cfg.Host, RootCAs: roots, MinVersion: tls.VersionTLS12})
			if failure.Status != "" {
				t.Fatalf("SMTP %s failed: %+v", mode, failure)
			}
			defer conn.close()
			if err := conn.client.Quit(); err != nil {
				t.Fatal(err)
			}
			select {
			case auth := <-received:
				if auth != "\x00smtp-user\x00smtp-password" {
					t.Fatal("invalid SMTP PLAIN authentication payload")
				}
			case <-ctx.Done():
				t.Fatal("SMTP fixture did not receive authentication")
			}
		})
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMetadataDiscovery(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:0a00:0001::"} {
		if publicAddress(netip.MustParseAddr(addr)) {
			t.Fatalf("metadata lookup allowed a restricted address: %s", addr)
		}
	}
	for _, addr := range []string{"8.8.8.8", "2606:4700::1111"} {
		if !publicAddress(netip.MustParseAddr(addr)) {
			t.Fatalf("metadata lookup rejected a public address: %s", addr)
		}
	}
	m := newMetadataFetcher()
	const id = "https://client.example.test/metadata.json"
	requests := 0
	m.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=60"}},
			Body: io.NopCloser(strings.NewReader(`{"client_id":"https://client.example.test/metadata.json","client_name":"CIMD mail client","redirect_uris":["https://client.example.test/callback"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["private_key_jwt","none"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"]}`))}, nil
	})
	for range 2 {
		client, err := m.lookup(context.Background(), id)
		if err != nil || client.Method != "none" || !client.Refresh || !matchRedirect(client.Redirects, "https://client.example.test/callback") {
			t.Fatalf("metadata client was not resolved: %+v, %v", client, err)
		}
	}
	if requests != 1 {
		t.Fatalf("expected one metadata fetch, got %d", requests)
	}
	if _, err := m.lookup(context.Background(), "https://client.example.test/other.json"); err == nil {
		t.Fatal("metadata with mismatched client ID was accepted")
	}
	if _, err := m.lookup(context.Background(), "https://127.0.0.1/metadata.json"); err == nil {
		t.Fatal("loopback metadata URL was accepted")
	}
}

func TestSMTPInputAndStorageGuards(t *testing.T) {
	if _, err := parseMailbox("name@example.net\r\nBcc: other@example.net"); err == nil {
		t.Fatal("header injection passed mailbox validation")
	}
	a, dir := fixture(t)
	if other, err := openStore(dir); err == nil {
		other.lock.Close()
		t.Fatal("data directory permitted multiple writers")
	}
	cipher, err := a.store.encrypt(smtpConfig{Password: "test-secret"})
	if err != nil || strings.Contains(cipher, "test-secret") {
		t.Fatal("SMTP credentials were not encrypted")
	}
	var cfg smtpConfig
	if err = a.store.decrypt(cipher, &cfg); err != nil || cfg.Password != "test-secret" {
		t.Fatal("could not decrypt SMTP configuration")
	}
	if err = a.store.decrypt("AAAAAAAA"+cipher, &cfg); err == nil {
		t.Fatal("altered ciphertext was accepted")
	}
}
