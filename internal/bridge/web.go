package bridge

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

//go:embed web/*
var assets embed.FS

var pageTemplate = template.Must(template.ParseFS(assets, "web/index.html"))

type pageData struct {
	Mode         string
	CSRF         string
	Endpoint     string
	Consent      *consentRequest
	Transaction  string
	RedirectHost string
}

func (a *app) webRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(assets, "web")
	for _, asset := range []string{"app.css", "app.js", "theme.js"} {
		mux.HandleFunc("GET /assets/"+asset, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			http.ServeFileFS(w, r, static, asset)
		})
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { a.renderPage(w, r, nil) })
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("POST /api/smtp/test", a.smtpTest)
	mux.HandleFunc("POST /api/smtp/save", a.smtpSave)
	mux.HandleFunc("GET /api/dashboard", a.dashboard)
	mux.HandleFunc("POST /api/limits", a.saveLimits)
	mux.HandleFunc("POST /api/connections/revoke", a.revokeGrant)
	mux.HandleFunc("POST /api/password", a.changePassword)
}

func (a *app) browserCookie() string {
	if a.secure {
		return "__Host-litemail"
	}
	return "litemail-local"
}

func (a *app) browser(r *http.Request) string {
	c, err := r.Cookie(a.browserCookie())
	if err != nil {
		return ""
	}
	token, tag, ok := strings.Cut(c.Value, ".")
	if !ok || len(token) != 43 || !equal(tag, a.store.sign("browser", token)) {
		return ""
	}
	return token
}

func (a *app) setBrowser(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: a.browserCookie(), Value: token + "." + a.store.sign("browser", token),
		Path: "/", MaxAge: 12 * 60 * 60, Secure: a.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (a *app) admin(browser string) bool {
	if browser == "" {
		return false
	}
	var ok bool
	a.store.view(func(d database) { ok = d.Sessions[digest(browser)] > time.Now().Unix() })
	return ok
}

func (a *app) csrfOK(r *http.Request, token, proof string) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 0 && (len(origins) != 1 || origins[0] != a.base) {
		return false
	}
	return token != "" && equal(a.store.sign("csrf", token), proof)
}

func (a *app) seal(purpose string, value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	return encoded + "." + a.store.sign(purpose, encoded)
}

func (a *app) unseal(purpose, signed string, value any) bool {
	raw, tag, ok := strings.Cut(signed, ".")
	if !ok || !equal(tag, a.store.sign(purpose, raw)) {
		return false
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil && json.Unmarshal(data, value) == nil
}

func (a *app) renderPage(w http.ResponseWriter, r *http.Request, req *consentRequest) {
	browser := a.browser(r)
	if browser == "" {
		browser = randomToken()
		a.setBrowser(w, browser)
	}
	data := pageData{Mode: "login", CSRF: a.store.sign("csrf", browser), Endpoint: a.resourceURL(), Consent: req}
	a.store.view(func(d database) {
		switch {
		case d.Password == "":
			data.Mode = "setup"
		case d.Sessions[digest(browser)] > time.Now().Unix() && req != nil:
			data.Mode = "consent"
		case d.Sessions[digest(browser)] > time.Now().Unix():
			data.Mode = "dashboard"
		}
	})
	if req != nil {
		data.Transaction = a.seal("consent:"+browser, req)
		if target, err := url.Parse(req.Redirect); err == nil {
			data.RedirectHost = target.Host
			if data.Mode == "consent" {
				w.Header().Set("Content-Security-Policy", browserCSP+" "+target.Scheme+"://"+target.Host)
				// A native form POST needs its Origin for CSRF validation. Only send
				// the origin as referrer so the authorization query stays private.
				w.Header().Set("Referrer-Policy", "strict-origin")
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pageTemplate.ExecuteTemplate(w, "index.html", data)
}

func webError(w http.ResponseWriter, status int, message string) {
	jsonResponse(w, status, map[string]string{"error": message})
}

func (a *app) browserPost(w http.ResponseWriter, r *http.Request, requireAdmin bool) (string, bool) {
	browser := a.browser(r)
	if !a.csrfOK(r, browser, r.Header.Get("X-CSRF-Token")) {
		webError(w, 403, "Your browser session expired. Reload this page and try again.")
		return "", false
	}
	if requireAdmin && !a.admin(browser) {
		webError(w, 401, "Sign in again to continue.")
		return "", false
	}
	return browser, true
}

const passwordIterations = 600000

func passwordValid(value string) bool { return len(value) >= 12 && len(value) <= 256 }

func passwordHash(password string) string {
	salt := randomToken()
	key, err := pbkdf2.Key(sha256.New, password, []byte(salt), passwordIterations, 32)
	if err != nil {
		panic(err)
	}
	return salt + "." + base64.RawURLEncoding.EncodeToString(key)
}

func checkPassword(password, encoded string) bool {
	salt, want, ok := strings.Cut(encoded, ".")
	if !ok || !passwordValid(password) {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, []byte(salt), passwordIterations, 32)
	return err == nil && equal(base64.RawURLEncoding.EncodeToString(key), want)
}

func addSession(d *database, token string, now time.Time) {
	d.prune(now)
	if len(d.Sessions) >= 32 {
		var oldest string
		for k, v := range d.Sessions {
			if oldest == "" || v < d.Sessions[oldest] {
				oldest = k
			}
		}
		delete(d.Sessions, oldest)
	}
	d.Sessions[digest(token)] = now.Add(12 * time.Hour).Unix()
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	browser, ok := a.browserPost(w, r, false)
	if !ok {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := readJSON(w, r, 2<<10, &body); err != nil {
		webError(w, 400, "Enter your admin password.")
		return
	}
	if !a.allowed("login", 30, time.Minute) {
		w.Header().Set("Retry-After", "60")
		webError(w, 429, "Too many sign-in attempts. Wait one minute and try again.")
		return
	}
	select {
	case a.authSlots <- struct{}{}:
		defer func() { <-a.authSlots }()
	default:
		webError(w, 429, "Sign-in is busy. Try again shortly.")
		return
	}
	var stored string
	a.store.view(func(d database) { stored = d.Password })
	if !checkPassword(body.Password, stored) {
		webError(w, 401, "The admin password is incorrect.")
		return
	}
	token := randomToken()
	err := a.store.update(func(d *database) error {
		if stored != d.Password {
			return errBrowser
		}
		delete(d.Sessions, digest(browser))
		addSession(d, token, time.Now())
		return nil
	})
	if err != nil {
		webError(w, 503, "Sign-in could not be saved. Try again.")
		return
	}
	a.setBrowser(w, token)
	w.WriteHeader(204)
}

var errBrowser = errors.New("browser session changed")
var errConfigChanged = errors.New("SMTP configuration changed")

func requireBrowser(d *database, browser string) error {
	if d.Sessions[digest(browser)] <= time.Now().Unix() {
		return errBrowser
	}
	return nil
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	browser, ok := a.browserPost(w, r, true)
	if !ok {
		return
	}
	if err := a.store.update(func(d *database) error { delete(d.Sessions, digest(browser)); return nil }); err != nil {
		webError(w, 503, "Sign-out could not be saved. Try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.browserCookie(), Path: "/", MaxAge: -1, Secure: a.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	w.WriteHeader(204)
}

type smtpSubmission struct {
	Config        smtpConfig `json:"config"`
	SetupKey      string     `json:"setup_key"`
	AdminPassword string     `json:"admin_password"`
	Receipt       string     `json:"receipt"`
}

type smtpReceipt struct {
	Signature string
	Expires   int64
}

func (a *app) readSMTP(w http.ResponseWriter, r *http.Request) (smtpSubmission, string, string, bool) {
	browser, ok := a.browserPost(w, r, false)
	var body smtpSubmission
	if !ok {
		return body, "", "", false
	}
	if err := readJSON(w, r, 8<<10, &body); err != nil {
		webError(w, 400, "Enter valid SMTP settings.")
		return body, "", "", false
	}
	var password, stored string
	a.store.view(func(d database) { password = d.Password; stored = d.SMTP })
	if password == "" {
		if !equal(digest(strings.TrimSpace(body.SetupKey)), a.setupKeyHash) {
			webError(w, 403, "Enter the SETUP_KEY configured for this deployment.")
			return body, "", "", false
		}
	} else if !a.admin(browser) {
		webError(w, 401, "Sign in again to manage SMTP.")
		return body, "", "", false
	}
	if body.Config.Username != "" && body.Config.Password == "" && stored != "" {
		var existing smtpConfig
		if err := a.store.decrypt(stored, &existing); err != nil {
			webError(w, 503, "The server could not read SMTP settings.")
			return body, "", "", false
		}
		if strings.EqualFold(existing.Host, strings.TrimSpace(body.Config.Host)) &&
			existing.Port == body.Config.Port && existing.Username == body.Config.Username && existing.Encryption == body.Config.Encryption {
			body.Config.Password = existing.Password
		}
	}
	if err := body.Config.validate(); err != nil {
		webError(w, 400, err.Error())
		return body, "", "", false
	}
	return body, browser, stored, true
}

func (a *app) receiptSignature(cfg smtpConfig, stored string) string {
	raw, _ := json.Marshal(cfg)
	return a.store.sign("tested SMTP configuration", digest(stored)+string(raw))
}

func (a *app) smtpTest(w http.ResponseWriter, r *http.Request) {
	body, browser, stored, ok := a.readSMTP(w, r)
	if !ok {
		return
	}
	select {
	case a.smtpTests <- struct{}{}:
		defer func() { <-a.smtpTests }()
	default:
		webError(w, 429, "SMTP connection testing is busy. Try again shortly.")
		return
	}
	if f := testSMTP(r.Context(), body.Config); f.Status != "" {
		webError(w, 422, f.Message)
		return
	}
	receipt := smtpReceipt{a.receiptSignature(body.Config, stored), time.Now().Add(10 * time.Minute).Unix()}
	jsonResponse(w, 200, map[string]string{"receipt": a.seal("smtp test:"+browser, receipt)})
}

func (a *app) smtpSave(w http.ResponseWriter, r *http.Request) {
	body, browser, stored, ok := a.readSMTP(w, r)
	if !ok {
		return
	}
	var receipt smtpReceipt
	if !a.unseal("smtp test:"+browser, body.Receipt, &receipt) || receipt.Expires <= time.Now().Unix() ||
		!equal(receipt.Signature, a.receiptSignature(body.Config, stored)) {
		webError(w, 400, "Test these SMTP settings before saving.")
		return
	}
	var newHash string
	if stored == "" {
		if !passwordValid(body.AdminPassword) {
			webError(w, 400, "Choose an admin password between 12 and 256 UTF-8 bytes.")
			return
		}
		select {
		case a.authSlots <- struct{}{}:
			defer func() { <-a.authSlots }()
		default:
			webError(w, 429, "Setup is busy. Try again shortly.")
			return
		}
		newHash = passwordHash(body.AdminPassword)
	}
	cipher, err := a.store.encrypt(body.Config)
	if err != nil {
		webError(w, 503, "The server could not encrypt SMTP settings.")
		return
	}
	session := randomToken()
	err = a.store.update(func(d *database) error {
		if d.SMTP != stored {
			return errConfigChanged
		}
		if d.Password == "" && newHash != "" {
			d.Password = newHash
			addSession(d, session, time.Now())
		} else if err := requireBrowser(d, browser); err != nil {
			return err
		}
		d.SMTP = cipher
		return nil
	})
	if errors.Is(err, errConfigChanged) {
		webError(w, 409, "SMTP settings changed. Reload and test again.")
		return
	}
	if err != nil {
		webError(w, 503, "SMTP settings could not be saved. Try again.")
		return
	}
	if newHash != "" {
		a.setBrowser(w, session)
	}
	w.WriteHeader(204)
}

type connectionRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
}

func (a *app) dashboard(w http.ResponseWriter, r *http.Request) {
	if !a.admin(a.browser(r)) {
		webError(w, 401, "Sign in again to continue.")
		return
	}
	var cfg smtpConfig
	var l limits
	connections := []connectionRow{}
	history := []historyEntry{}
	now := time.Now().Unix()
	a.store.view(func(d database) {
		_ = a.store.decrypt(d.SMTP, &cfg)
		l = d.Limits
		for id, g := range d.Grants {
			if g.Expires > now && g.Resource == a.resourceURL() {
				connections = append(connections, connectionRow{id, g.Name, g.Created, g.Expires})
			}
		}
		for i := len(d.History) - 1; i >= 0; i-- {
			if row := d.History[i]; row.At > time.Now().Add(-30*24*time.Hour).Unix() {
				history = append(history, row)
			}
		}
	})
	cfg.Password = ""
	slices.SortFunc(connections, func(a, b connectionRow) int {
		if a.Created != b.Created {
			if a.Created > b.Created {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	jsonResponse(w, 200, map[string]any{"smtp": cfg, "limits": l, "connections": connections, "history": history})
}

func (a *app) saveLimits(w http.ResponseWriter, r *http.Request) {
	browser, ok := a.browserPost(w, r, true)
	if !ok {
		return
	}
	var value limits
	if readJSON(w, r, 4096, &value) != nil || !value.valid() {
		webError(w, 400, "Check the range of each limit. Attachments must fit inside the request limit after base64 encoding.")
		return
	}
	err := a.store.update(func(d *database) error {
		if err := requireBrowser(d, browser); err != nil {
			return err
		}
		d.Limits = value
		return nil
	})
	if err != nil {
		webError(w, 503, "Limits could not be saved. Try again.")
		return
	}
	w.WriteHeader(204)
}

func (a *app) revokeGrant(w http.ResponseWriter, r *http.Request) {
	browser, ok := a.browserPost(w, r, true)
	if !ok {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if readJSON(w, r, 1024, &req) != nil || len(req.ID) != 43 {
		webError(w, 400, "Choose a connection to revoke.")
		return
	}
	err := a.store.update(func(d *database) error {
		if err := requireBrowser(d, browser); err != nil {
			return err
		}
		d.removeGrant(req.ID)
		return nil
	})
	if err != nil {
		webError(w, 503, "Access could not be revoked. Try again.")
		return
	}
	w.WriteHeader(204)
}

func (a *app) changePassword(w http.ResponseWriter, r *http.Request) {
	browser, ok := a.browserPost(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if readJSON(w, r, 4096, &req) != nil || !passwordValid(req.New) {
		webError(w, 400, "Choose a new password between 12 and 256 UTF-8 bytes.")
		return
	}
	select {
	case a.authSlots <- struct{}{}:
		defer func() { <-a.authSlots }()
	default:
		webError(w, 429, "Password updates are busy. Try again shortly.")
		return
	}
	var stored string
	a.store.view(func(d database) { stored = d.Password })
	if !checkPassword(req.Current, stored) {
		webError(w, 401, "The current password is incorrect.")
		return
	}
	hash, token := passwordHash(req.New), randomToken()
	err := a.store.update(func(d *database) error {
		if err := requireBrowser(d, browser); err != nil || stored != d.Password {
			return errBrowser
		}
		d.Password = hash
		clear(d.Sessions)
		addSession(d, token, time.Now())
		return nil
	})
	if err != nil {
		webError(w, 503, "The password could not be saved. Try again.")
		return
	}
	a.setBrowser(w, token)
	w.WriteHeader(204)
}
