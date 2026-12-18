package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cachedMetadata struct {
	Client oauthClient
	Until  time.Time
}

type metadataFetcher struct {
	mu     sync.Mutex
	cache  map[string]cachedMetadata
	client *http.Client
	slots  chan struct{}
}

var errMetadata = errors.New("invalid client metadata")

// Permit public addresses only, and dial the exact IP returned by this lookup.
var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, prefix := range specialNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func newMetadataFetcher() *metadataFetcher {
	transport := &http.Transport{MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 4 * time.Second, MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || port != "443" {
				return nil, errMetadata
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errMetadata
			}
			for _, ip := range ips {
				if !publicAddress(ip) {
					return nil, errMetadata
				}
			}
			dial := net.Dialer{Timeout: 2 * time.Second}
			for _, ip := range ips {
				c, err := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
			}
			return nil, errMetadata
		}}
	return &metadataFetcher{cache: map[string]cachedMetadata{}, slots: make(chan struct{}, 4),
		client: &http.Client{Transport: transport, Timeout: 6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (m *metadataFetcher) lookup(ctx context.Context, id string) (oauthClient, error) {
	u, err := url.Parse(id)
	if err != nil || len(id) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path == "" || u.Path == "/" || strings.ContainsAny(id, "#\\") || (u.Port() != "" && u.Port() != "443") ||
		loopbackHost(u.Hostname()) {
		return oauthClient{}, errMetadata
	}
	m.mu.Lock()
	cached := m.cache[id]
	m.mu.Unlock()
	if time.Now().Before(cached.Until) {
		return cached.Client, nil
	}
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	default:
		return oauthClient{}, errMetadata
	}
	req, err := http.NewRequestWithContext(ctx, "GET", id, nil)
	if err != nil {
		return oauthClient{}, errMetadata
	}
	req.Header.Set("Accept", "application/json")
	res, err := m.client.Do(req)
	if err != nil {
		return oauthClient{}, errMetadata
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.EqualFold(strings.TrimSpace(strings.SplitN(res.Header.Get("Content-Type"), ";", 2)[0]), "application/json") {
		return oauthClient{}, errMetadata
	}
	const limit = 32 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var meta clientMetadata
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &meta) != nil || meta.ID != id || meta.Name == "" || !metadataValid(meta) {
		return oauthClient{}, errMetadata
	}
	if meta.Method == "" {
		meta.Method = "none"
	}
	if (len(meta.Methods) > 0 && !slices.Contains(meta.Methods, "none")) ||
		(len(meta.Methods) == 0 && meta.Method != "none") {
		return oauthClient{}, errMetadata
	}
	client := oauthClient{Name: meta.Name, Redirects: meta.Redirects, Method: "none", Refresh: slices.Contains(meta.Grants, "refresh_token")}
	if ttl := cacheTTL(res.Header); ttl > 0 {
		m.mu.Lock()
		now := time.Now()
		for key, v := range m.cache {
			if !now.Before(v.Until) {
				delete(m.cache, key)
			}
		}
		if len(m.cache) < 256 {
			m.cache[id] = cachedMetadata{Client: client, Until: now.Add(ttl)}
		}
		m.mu.Unlock()
	}
	return client, nil
}

func cacheTTL(h http.Header) time.Duration {
	ttl := 60
	for _, directive := range strings.Split(strings.Join(h.Values("Cache-Control"), ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(name) {
		case "no-cache", "no-store":
			return 0
		case "max-age":
			n, err := strconv.Atoi(strings.Trim(value, `"`))
			if err != nil || n < 0 {
				return 0
			}
			ttl = min(n, 600)
		}
	}
	if age, err := strconv.Atoi(h.Get("Age")); err == nil && age > 0 {
		ttl -= age
	}
	return time.Duration(ttl) * time.Second
}
