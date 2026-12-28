package bridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.0.0"
const scope = "email:send"
const browserCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

type app struct {
	store         *store
	imap          imapTarget
	mailRoots     *x509.CertPool
	dialMail      mailDialer
	archiveMu     sync.Mutex
	archiving     map[string]bool
	base          string
	host          string
	secure        bool
	setupKeyHash  string
	mcpSlots      chan struct{}
	smtpTests     chan struct{}
	authSlots     chan struct{}
	controlsMu    sync.Mutex
	running       int
	smtpWait      chan struct{}
	cancellations map[string]context.CancelFunc
	guard         map[string]attemptWindow
	cimd          *metadataFetcher
}

type attemptWindow struct {
	until time.Time
	count int
}

func configValue(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func newApp(s *store, publicURL, setupKeyHash string) (*app, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(publicURL, "#") {
		return nil, errors.New("PUBLIC_URL must be an origin such as https://mail.example.com")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname())) {
		return nil, errors.New("PUBLIC_URL requires HTTPS except on loopback")
	}
	u.Host = strings.ToLower(u.Host)
	port, err := strconv.Atoi(configValue("IMAP_PORT", "993"))
	host, folder := os.Getenv("IMAP_HOST"), os.Getenv("IMAP_SENT_FOLDER")
	if err != nil || port < 1 || port > 65535 || !headerValue(folder) || len(folder) > 4096 {
		return nil, errors.New("invalid IMAP_PORT or IMAP_SENT_FOLDER")
	}
	return &app{store: s, dialMail: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, imap: imapTarget{Host: host, Port: port, Folder: folder}, base: u.Scheme + "://" + u.Host, host: u.Host, secure: u.Scheme == "https",
		setupKeyHash: setupKeyHash,
		mcpSlots:     make(chan struct{}, 8), smtpTests: make(chan struct{}, 2), authSlots: make(chan struct{}, 4),
		guard: map[string]attemptWindow{}, cimd: newMetadataFetcher()}, nil
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", a.mcp)
	mux.HandleFunc("GET /api/status", a.statusEndpoint)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", a.protectedResource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", a.protectedResource)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", a.authorizationMetadata)
	mux.HandleFunc("POST /oauth/register", a.register)
	mux.HandleFunc("GET /oauth/authorize", a.authorizePage)
	mux.HandleFunc("POST /oauth/authorize", a.authorizeAction)
	mux.HandleFunc("POST /oauth/token", a.token)
	mux.HandleFunc("POST /oauth/revoke", a.revoke)
	a.webRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", browserCSP)
		if a.secure {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.URL.Path == "/healthz" && (r.Method == "GET" || r.Method == "HEAD") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !strings.EqualFold(r.Host, a.host) {
			http.Error(w, "Unexpected host. Check PUBLIC_URL and preserve Host at the reverse proxy.", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *app) allowed(key string, limit int, window time.Duration) bool {
	a.controlsMu.Lock()
	defer a.controlsMu.Unlock()
	now := time.Now()
	b := a.guard[key]
	if !now.Before(b.until) {
		b = attemptWindow{until: now.Add(window)}
	}
	if b.count >= limit {
		return false
	}
	b.count++
	a.guard[key] = b
	return true
}

func randomBytes() string {
	var raw [32]byte
	rand.Read(raw[:])
	return string(raw[:])
}

func randomToken() string { return base64.RawURLEncoding.EncodeToString([]byte(randomBytes())) }

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

var errJSON = errors.New("expected a JSON object with the documented fields")

func strictJSON(data io.Reader, value any) error {
	d := json.NewDecoder(data)
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		return errJSON
	}
	return nil
}

func contentType(r *http.Request, want string) bool {
	got, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && got == want
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, value any) error {
	if !contentType(r, "application/json") {
		return errJSON
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return strictJSON(r.Body, value)
}

func readForm(w http.ResponseWriter, r *http.Request, max int64) (url.Values, error) {
	if !contentType(r, "application/x-www-form-urlencoded") {
		return nil, errors.New("expected form data")
	}
	r.Body = http.MaxBytesReader(w, r.Body, max)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	v, err := url.ParseQuery(string(raw))
	return v, err
}

func periodicCleanup(ctx context.Context, s *store) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := s.update(func(d *database) error { d.prune(now); return nil }); err != nil {
				log.Print("could not prune expired application state")
			}
		}
	}
}

func Run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			client := http.Client{Timeout: 3 * time.Second}
			resp, err := client.Get("http://127.0.0.1:8080/healthz")
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				return errors.New("health check failed")
			}
			return nil
		default:
			return errors.New("unknown command")
		}
	}
	return runServer()
}

var errSetupKeyRequired = errors.New("SETUP_KEY is required. Set it in .env or in the container environment before starting")

func runServer() error {
	setupKey := strings.TrimSpace(os.Getenv("SETUP_KEY"))
	if setupKey == "" {
		return errSetupKeyRequired
	}

	dir := configValue("DATA_DIR", "data")
	publicURL := configValue("PUBLIC_URL", "http://localhost:8080")
	s, err := openStore(dir)
	if err != nil {
		return err
	}
	defer s.lock.Close()
	a, err := newApp(s, publicURL, digest(setupKey))
	if err != nil {
		return err
	}
	server := &http.Server{Addr: configValue("LISTEN_ADDR", "127.0.0.1:8080"), Handler: a.routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 110 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	archiveDone := make(chan struct{})
	go func() {
		defer close(archiveDone)
		a.archiveWorker(ctx)
	}()
	defer func() {
		stop()
		<-archiveDone
	}()
	go periodicCleanup(ctx, s)
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	log.Printf("Lite Mail MCP serving %s", a.base)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}
