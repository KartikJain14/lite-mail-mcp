package bridge

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type oauthClient struct {
	Name       string   `json:"client_name"`
	Redirects  []string `json:"redirect_uris"`
	Method     string   `json:"token_endpoint_auth_method"`
	SecretHash string   `json:"secret_hash,omitempty"`
	Refresh    bool     `json:"refresh"`
	Expires    int64    `json:"expires,omitempty"`
}

type grant struct {
	Client   string
	Name     string
	Resource string
	Scope    string
	Created  int64
	Expires  int64
}

type authCode struct {
	Request consentRequest
	Expires int64
	Used    bool
}

type accessToken struct {
	Grant   string
	Expires int64
}

type refreshToken struct {
	Grant   string
	Expires int64
	Used    bool
}

type consentRequest struct {
	Client    string
	Name      string
	Redirect  string
	Challenge string
	State     string
	Resource  string
	Scope     string
	Expires   int64
	Nonce     string
}

type clientMetadata struct {
	ID        string   `json:"client_id"`
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
	Method    string   `json:"token_endpoint_auth_method"`
	Methods   []string `json:"token_endpoint_auth_methods_supported"`
	Grants    []string `json:"grant_types"`
	Responses []string `json:"response_types"`
	Scope     string   `json:"scope"`
}

const accessLife = 15 * time.Minute
const grantLife = 90 * 24 * time.Hour
const refreshLife = 30 * 24 * time.Hour

var errOAuthGrant = errors.New("invalid_grant")
var errOAuthClient = errors.New("invalid_client")
var errOAuthCapacity = errors.New("temporarily_unavailable")
var errOAuthScope = errors.New("invalid_scope")

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (a *app) resourceURL() string { return a.base + "/mcp" }

func (a *app) protectedResource(w http.ResponseWriter, _ *http.Request) {
	jsonResponse(w, 200, map[string]any{
		"resource": a.resourceURL(), "authorization_servers": []string{a.base}, "scopes_supported": []string{scope},
		"bearer_methods_supported": []string{"header"}, "resource_name": "Lite Mail MCP",
	})
}

func (a *app) authorizationMetadata(w http.ResponseWriter, _ *http.Request) {
	jsonResponse(w, 200, map[string]any{
		"issuer": a.base, "authorization_endpoint": a.base + "/oauth/authorize", "token_endpoint": a.base + "/oauth/token",
		"registration_endpoint": a.base + "/oauth/register", "revocation_endpoint": a.base + "/oauth/revoke",
		"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":      []string{"none", "client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":           []string{"S256"}, "scopes_supported": []string{scope},
		"authorization_response_iss_parameter_supported": true, "client_id_metadata_document_supported": true,
	})
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	jsonResponse(w, status, map[string]string{"error": code, "error_description": description})
}

func repeated(v url.Values, fields ...string) bool {
	for _, f := range fields {
		if len(v[f]) > 1 {
			return true
		}
	}
	return false
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func redirectURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		strings.ContainsAny(raw, "#\\\r\n\t") ||
		!(u.Scheme == "https" || (u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return nil, false
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) == nil && strings.IndexFunc(host, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-')
	}) >= 0 {
		return nil, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, false
	}
	for _, p := range []string{"code", "error", "error_description", "iss", "state"} {
		if q.Has(p) {
			return nil, false
		}
	}
	return u, true
}

func matchRedirect(registered []string, raw string) bool {
	u, ok := redirectURL(raw)
	if !ok {
		return false
	}
	for _, v := range registered {
		if v == raw {
			return true
		}
		// RFC 8252 permits a varying port for native loopback IP redirects.
		if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && ip != nil && ip.IsLoopback() {
			old, _ := url.Parse(v)
			if old.Scheme == u.Scheme && old.Hostname() == u.Hostname() &&
				old.EscapedPath() == u.EscapedPath() && old.RawQuery == u.RawQuery && old.ForceQuery == u.ForceQuery {
				return true
			}
		}
	}
	return false
}

func metadataValid(m clientMetadata) bool {
	if len(m.Name) > 120 || !headerValue(m.Name) || len(m.Redirects) < 1 || len(m.Redirects) > 10 {
		return false
	}
	for _, raw := range m.Redirects {
		if _, ok := redirectURL(raw); !ok {
			return false
		}
	}
	// Clients may advertise capabilities for multiple authorization servers.
	// This server selects the authorization-code flow and advertises its own grants.
	return (m.Responses == nil || slices.Contains(m.Responses, "code")) &&
		(m.Grants == nil || slices.Contains(m.Grants, "authorization_code"))
}

func (a *app) register(w http.ResponseWriter, r *http.Request) {
	if !a.allowed("register", 60, time.Minute) {
		oauthError(w, 429, "temporarily_unavailable", "Registration limit reached. Retry shortly.")
		return
	}
	var m clientMetadata
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	raw, err := io.ReadAll(r.Body)
	if m.Method = "client_secret_basic"; !contentType(r, "application/json") || err != nil ||
		json.Unmarshal(raw, &m) != nil || !metadataValid(m) || m.ID != "" {
		oauthError(w, 400, "invalid_client_metadata", "Supply valid HTTPS or loopback redirect URIs and authorization-code metadata.")
		return
	}
	if m.Name == "" {
		m.Name = "OAuth client"
	}
	switch m.Method {
	case "none", "client_secret_basic", "client_secret_post":
	default:
		oauthError(w, 400, "invalid_client_metadata", "Unsupported token endpoint authentication method.")
		return
	}
	if m.Scope != "" && !validScope(m.Scope) {
		oauthError(w, 400, "invalid_client_metadata", "The supported scope is "+scope+".")
		return
	}
	id := randomToken()
	now := time.Now()
	client := oauthClient{Name: m.Name, Redirects: m.Redirects, Method: m.Method,
		Refresh: slices.Contains(m.Grants, "refresh_token"), Expires: now.Add(24 * time.Hour).Unix()}
	res := map[string]any{"client_id": id, "client_id_issued_at": now.Unix(), "client_name": client.Name,
		"redirect_uris": client.Redirects, "token_endpoint_auth_method": client.Method,
		"grant_types": []string{"authorization_code"}, "response_types": []string{"code"}, "scope": scope}
	if client.Refresh {
		res["grant_types"] = []string{"authorization_code", "refresh_token"}
	}
	if client.Method != "none" {
		secret := randomToken()
		client.SecretHash = digest(secret)
		res["client_secret"] = secret
		res["client_secret_expires_at"] = 0
	}
	err = a.store.update(func(d *database) error {
		d.prune(now)
		if len(d.Clients) >= 1000 {
			return errOAuthCapacity
		}
		d.Clients[id] = client
		return nil
	})
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable", "Registration is temporarily unavailable.")
		return
	}
	jsonResponse(w, 201, res)
}

func (a *app) resourceMatches(resource string) bool {
	if resource == "" {
		return true
	} // Older clients select this server's sole resource implicitly.
	u, err := url.Parse(resource)
	return err == nil && strings.EqualFold(u.Scheme+"://"+u.Host, a.base) &&
		u.User == nil && u.Path == "/mcp" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && !strings.Contains(resource, "#")
}

func validScope(value string) bool {
	return strings.TrimSpace(value) == scope
}

func (a *app) authorizationClient(r *http.Request, id string) (oauthClient, bool) {
	if strings.HasPrefix(id, "https://") {
		client, err := a.cimd.lookup(r.Context(), id)
		return client, err == nil
	}
	var client oauthClient
	a.store.view(func(d database) { client = d.Clients[id] })
	return client, client.Method != "" && (client.Expires == 0 || client.Expires > time.Now().Unix())
}

func (a *app) authorizePage(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(r.URL.RawQuery) > 8<<10 || repeated(q, "client_id", "redirect_uri", "state") {
		http.Error(w, "Invalid authorization request.", 400)
		return
	}
	client, ok := a.authorizationClient(r, q.Get("client_id"))
	if !ok {
		if strings.HasPrefix(q.Get("client_id"), "https://") {
			http.Error(w, "OAuth client metadata could not be loaded or does not support this authorization flow.", 400)
			return
		}
		http.Error(w, "OAuth client is unknown or expired. Reconnect from your MCP client to register again.", 400)
		return
	}
	if !matchRedirect(client.Redirects, q.Get("redirect_uri")) {
		http.Error(w, "The OAuth callback URL does not match the client's registered redirect URI.", 400)
		return
	}
	req := consentRequest{
		Client: q.Get("client_id"), Name: client.Name, Redirect: q.Get("redirect_uri"), Challenge: q.Get("code_challenge"),
		State: q.Get("state"), Resource: a.resourceURL(), Scope: scope, Expires: time.Now().Add(15 * time.Minute).Unix(),
		Nonce: randomToken(),
	}
	if repeated(q, "response_type", "code_challenge", "code_challenge_method", "scope", "resource", "response_mode") {
		a.oauthRedirect(w, r, req, "error", "invalid_request")
		return
	}
	if q.Get("response_type") != "code" {
		a.oauthRedirect(w, r, req, "error", "unsupported_response_type")
		return
	}
	if q.Has("response_mode") && q.Get("response_mode") != "query" {
		a.oauthRedirect(w, r, req, "error", "invalid_request")
		return
	}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(req.Challenge)
	if q.Get("code_challenge_method") != "S256" || err != nil || len(challenge) != 32 {
		a.oauthRedirect(w, r, req, "error", "invalid_request")
		return
	}
	if q.Has("scope") && !validScope(q.Get("scope")) {
		a.oauthRedirect(w, r, req, "error", "invalid_scope")
		return
	}
	if !a.resourceMatches(q.Get("resource")) {
		a.oauthRedirect(w, r, req, "error", "invalid_target")
		return
	}
	a.renderPage(w, r, &req)
}

func (a *app) oauthRedirect(w http.ResponseWriter, r *http.Request, req consentRequest, field, value string) {
	u, _ := url.Parse(req.Redirect)
	q := u.Query()
	q.Set(field, value)
	q.Set("iss", a.base)
	if req.State != "" {
		q.Set("state", req.State)
	}
	u.RawQuery = q.Encode()
	// Consent uses a same-origin form; continue with a top-level GET to the callback.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (a *app) authorizeAction(w http.ResponseWriter, r *http.Request) {
	f, err := readForm(w, r, 20<<10)
	if err != nil {
		http.Error(w, "Invalid authorization form. Open the connection request again.", 400)
		return
	}
	browser := a.browser(r)
	if !a.csrfOK(r, browser, f.Get("csrf")) {
		http.Error(w, "Could not verify the authorization form. Open the connection request again.", 403)
		return
	}
	var req consentRequest
	if !a.unseal("consent:"+browser, f.Get("transaction"), &req) || req.Expires <= time.Now().Unix() {
		http.Error(w, "The connection request expired. Start the connection again from your client.", 400)
		return
	}
	if !a.admin(browser) {
		http.Error(w, "Sign in before authorizing a client.", 403)
		return
	}
	decision := f.Get("decision")
	if decision == "deny" {
		a.oauthRedirect(w, r, req, "error", "access_denied")
		return
	}
	if decision != "allow" {
		http.Error(w, "Invalid authorization decision.", 400)
		return
	}
	client, ok := a.authorizationClient(r, req.Client)
	if !ok || !matchRedirect(client.Redirects, req.Redirect) {
		a.oauthRedirect(w, r, req, "error", "invalid_request")
		return
	}
	code := a.store.sign("authorization code", req.Nonce)
	now := time.Now()
	err = a.store.update(func(d *database) error {
		d.prune(now)
		key := digest(code)
		if d.Sessions[digest(browser)] <= now.Unix() || d.SMTP == "" {
			return errOAuthGrant
		}
		if _, exists := d.Codes[key]; exists {
			return errOAuthGrant
		}
		if len(d.Codes) >= 1000 || (d.Clients[req.Client].Method == "" && len(d.Clients) >= 1000) {
			return errOAuthCapacity
		}
		client.Expires = 0
		d.Clients[req.Client] = client
		d.Codes[key] = authCode{Request: req, Expires: now.Add(5 * time.Minute).Unix()}
		return nil
	})
	if err != nil {
		if errors.Is(err, errOAuthGrant) {
			a.oauthRedirect(w, r, req, "error", "access_denied")
			return
		}
		a.oauthRedirect(w, r, req, "error", "temporarily_unavailable")
		return
	}
	a.oauthRedirect(w, r, req, "code", code)
}

func clientAuthentication(r *http.Request, f url.Values) (id, secret, method string, ok bool) {
	if r.Header.Get("Authorization") != "" {
		user, pass, valid := r.BasicAuth()
		if !valid || f.Has("client_secret") || f.Has("client_id") {
			return "", "", "", false
		}
		user, err := url.QueryUnescape(user)
		if err != nil {
			return "", "", "", false
		}
		pass, err = url.QueryUnescape(pass)
		return user, pass, "client_secret_basic", err == nil
	}
	method = "none"
	if f.Has("client_secret") {
		method = "client_secret_post"
	}
	return f.Get("client_id"), f.Get("client_secret"), method, true
}

func (d *database) checkClient(id, secret, method string, now int64) (oauthClient, bool) {
	client, ok := d.Clients[id]
	return client, ok && client.Method == method && (client.Expires == 0 || client.Expires > now) &&
		(method == "none" || equal(client.SecretHash, digest(secret)))
}

func verifierValid(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}

func (a *app) token(w http.ResponseWriter, r *http.Request) {
	f, err := readForm(w, r, 16<<10)
	if err != nil || repeated(f, "client_id", "client_secret", "grant_type", "scope", "resource", "code", "redirect_uri", "code_verifier", "refresh_token") {
		oauthError(w, 400, "invalid_request", "Supply unique OAuth form parameters.")
		return
	}
	if !a.resourceMatches(f.Get("resource")) {
		oauthError(w, 400, "invalid_target", "Use the discovered MCP resource URL.")
		return
	}
	kind := f.Get("grant_type")
	if kind != "authorization_code" && kind != "refresh_token" {
		oauthError(w, 400, "unsupported_grant_type", "Use authorization_code or refresh_token.")
		return
	}
	id, secret, method, ok := clientAuthentication(r, f)
	if !ok {
		a.invalidClient(w, r)
		return
	}
	if !a.allowed("token", 360, time.Minute) {
		oauthError(w, 429, "temporarily_unavailable", "Token request limit reached.")
		return
	}
	now := time.Now()
	access, refresh := randomToken(), randomToken()
	var issueRefresh, replayed bool
	err = a.store.update(func(d *database) error {
		d.prune(now)
		client, valid := d.checkClient(id, secret, method, now.Unix())
		if !valid {
			return errOAuthClient
		}
		if f.Has("scope") && !validScope(f.Get("scope")) {
			return errOAuthScope
		}
		var g grant
		var grantID string
		if kind == "authorization_code" {
			key := digest(f.Get("code"))
			c, exists := d.Codes[key]
			if !exists || c.Used || c.Expires <= now.Unix() || c.Request.Client != id || c.Request.Resource != a.resourceURL() ||
				c.Request.Redirect != f.Get("redirect_uri") || !verifierValid(f.Get("code_verifier")) ||
				!equal(c.Request.Challenge, digest(f.Get("code_verifier"))) {
				return errOAuthGrant
			}
			if len(d.Grants) >= 500 {
				return errOAuthCapacity
			}
			c.Used = true
			d.Codes[key] = c
			grantID = randomToken()
			g = grant{Client: id, Name: c.Request.Name, Resource: c.Request.Resource, Scope: c.Request.Scope,
				Created: now.Unix(), Expires: now.Add(grantLife).Unix()}
			d.Grants[grantID] = g
		} else {
			key := digest(f.Get("refresh_token"))
			t, exists := d.Refresh[key]
			g = d.Grants[t.Grant]
			if !exists || g.Client != id || g.Resource != a.resourceURL() {
				return errOAuthGrant
			}
			if t.Used {
				d.removeGrant(t.Grant)
				replayed = true
				return nil
			}
			t.Used = true
			d.Refresh[key] = t
			grantID = t.Grant
		}
		if len(d.Access) >= 8000 || len(d.Refresh) >= 16000 {
			return errOAuthCapacity
		}
		d.Access[digest(access)] = accessToken{Grant: grantID, Expires: min(g.Expires, now.Add(accessLife).Unix())}
		issueRefresh = client.Refresh
		if issueRefresh {
			d.Refresh[digest(refresh)] = refreshToken{Grant: grantID, Expires: min(g.Expires, now.Add(refreshLife).Unix())}
		}
		return nil
	})
	switch {
	case errors.Is(err, errOAuthClient):
		a.invalidClient(w, r)
	case errors.Is(err, errOAuthGrant) || replayed:
		oauthError(w, 400, "invalid_grant", "The code or refresh token is invalid, expired, or already used. Reconnect if needed.")
	case errors.Is(err, errOAuthScope):
		oauthError(w, 400, "invalid_scope", "The supported scope is "+scope+".")
	case err != nil:
		oauthError(w, 503, "temporarily_unavailable", "Token issuance is temporarily unavailable.")
	default:
		w.Header().Set("Pragma", "no-cache")
		result := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": int(accessLife.Seconds()), "scope": scope}
		if issueRefresh {
			result["refresh_token"] = refresh
		}
		jsonResponse(w, 200, result)
	}
}

func (a *app) invalidClient(w http.ResponseWriter, r *http.Request) {
	status := 400
	if r.Header.Get("Authorization") != "" {
		status = 401
		w.Header().Set("WWW-Authenticate", `Basic realm="Lite Mail MCP"`)
	}
	oauthError(w, status, "invalid_client", "Client authentication failed.")
}

func (d *database) removeGrant(id string) {
	delete(d.Grants, id)
	for k, v := range d.Access {
		if v.Grant == id {
			delete(d.Access, k)
		}
	}
	for k, v := range d.Refresh {
		if v.Grant == id {
			delete(d.Refresh, k)
		}
	}
}

func (a *app) revoke(w http.ResponseWriter, r *http.Request) {
	f, err := readForm(w, r, 16<<10)
	if err != nil || repeated(f, "client_id", "client_secret", "token", "token_type_hint") || f.Get("token") == "" {
		oauthError(w, 400, "invalid_request", "Supply a token to revoke.")
		return
	}
	id, secret, method, ok := clientAuthentication(r, f)
	if !ok {
		a.invalidClient(w, r)
		return
	}
	if !a.allowed("revoke", 120, time.Minute) {
		oauthError(w, 429, "temporarily_unavailable", "Revocation request limit reached.")
		return
	}
	err = a.store.update(func(d *database) error {
		if _, valid := d.checkClient(id, secret, method, time.Now().Unix()); !valid {
			return errOAuthClient
		}
		key := digest(f.Get("token"))
		if t := d.Refresh[key]; t.Grant != "" && d.Grants[t.Grant].Client == id {
			d.removeGrant(t.Grant)
		}
		if t := d.Access[key]; t.Grant != "" && d.Grants[t.Grant].Client == id {
			delete(d.Access, key)
		}
		return nil
	})
	if errors.Is(err, errOAuthClient) {
		a.invalidClient(w, r)
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable", "Revocation is temporarily unavailable.")
		return
	}
	w.WriteHeader(200)
}

func (a *app) bearer(w http.ResponseWriter, r *http.Request) (string, bool) {
	header := r.Header.Values("Authorization")
	challenge := `Bearer resource_metadata="` + a.base + `/.well-known/oauth-protected-resource/mcp", scope="` + scope + `"`
	if len(header) == 1 {
		scheme, token, ok := strings.Cut(header[0], " ")
		if ok && strings.EqualFold(scheme, "bearer") && len(token) == 43 {
			var g grant
			var t accessToken
			a.store.view(func(d database) { t = d.Access[digest(token)]; g = d.Grants[t.Grant] })
			now := time.Now().Unix()
			if t.Expires > now && g.Expires > now && g.Resource == a.resourceURL() {
				if g.Scope == scope {
					return t.Grant, true
				}
				w.Header().Set("WWW-Authenticate", challenge+`, error="insufficient_scope"`)
				http.Error(w, "Insufficient scope.", 403)
				return "", false
			}
		}
	}
	if len(header) > 0 {
		challenge += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "OAuth authorization is required.", 401)
	return "", false
}
