package bridge

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type limits struct {
	Rate          int `json:"rate"`
	Concurrency   int `json:"concurrency"`
	RequestMiB    int `json:"request_mib"`
	AttachmentMiB int `json:"attachment_mib"`
	Batch         int `json:"batch"`
}

var defaultLimits = limits{Rate: 60, Concurrency: 4, RequestMiB: 12, AttachmentMiB: 8, Batch: 20}

func (l limits) valid() bool {
	return l.Rate >= 1 && l.Rate <= 1000 && l.Concurrency >= 1 && l.Concurrency <= 16 &&
		l.RequestMiB >= 1 && l.RequestMiB <= 32 && l.AttachmentMiB >= 1 &&
		l.AttachmentMiB*4 <= l.RequestMiB*3 && l.Batch >= 1 && l.Batch <= 100
}

type database struct {
	Version  int
	Password string
	SMTP     string
	Limits   limits
	Clients  map[string]oauthClient
	Grants   map[string]grant
	Codes    map[string]authCode
	Access   map[string]accessToken
	Refresh  map[string]refreshToken
	Sessions map[string]int64
	Archives map[string]archiveJob
	Sends    map[string]sendRecord
	Keys     map[string]sendKey
	History  []historyEntry
	Rate     []int64
}

type store struct {
	mu       sync.RWMutex
	state    database
	dataFile string
	key      []byte
	lock     *os.File
}

func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := lockDirectory(dir)
	if err != nil {
		return nil, err
	}
	s := &store{dataFile: filepath.Join(dir, "state.json"), lock: lock}
	if err := s.load(dir); err != nil {
		lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *store) load(dir string) error {
	s.state = database{
		Version: 1, Limits: defaultLimits, Clients: map[string]oauthClient{}, Grants: map[string]grant{},
		Codes: map[string]authCode{}, Access: map[string]accessToken{}, Refresh: map[string]refreshToken{},
		Archives: map[string]archiveJob{}, Sessions: map[string]int64{}, Sends: map[string]sendRecord{}, Keys: map[string]sendKey{},
	}
	data, err := os.ReadFile(s.dataFile)
	if err == nil {
		if err := json.Unmarshal(data, &s.state); err != nil || s.state.Version != 1 || !s.state.Limits.valid() {
			return errors.New("invalid or unsupported state file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	keyFile := filepath.Join(dir, "master.key")
	s.key, err = os.ReadFile(keyFile)
	if errors.Is(err, os.ErrNotExist) && data == nil {
		s.key = []byte(randomBytes())
		err = atomicWrite(keyFile, s.key)
	}
	if err != nil || len(s.key) != 32 {
		return errors.New("cannot load the 32-byte master key")
	}
	if s.state.SMTP != "" {
		var cfg smtpConfig
		if err := s.decrypt(s.state.SMTP, &cfg); err != nil {
			return errors.New("cannot decrypt SMTP configuration with this master key")
		}
	}
	return nil
}

func (s *store) view(fn func(database)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.state)
}

func (s *store) update(fn func(*database) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.state
	next.Clients = maps.Clone(next.Clients)
	next.Grants = maps.Clone(next.Grants)
	next.Codes = maps.Clone(next.Codes)
	next.Access = maps.Clone(next.Access)
	next.Refresh = maps.Clone(next.Refresh)
	next.Sessions = maps.Clone(next.Sessions)
	next.Archives = maps.Clone(next.Archives)
	next.Sends = maps.Clone(next.Sends)
	next.Keys = maps.Clone(next.Keys)
	next.History = slices.Clone(next.History)
	next.Rate = slices.Clone(next.Rate)
	if err := fn(&next); err != nil {
		return err
	}
	data, err := json.Marshal(next)
	if err == nil {
		err = atomicWrite(s.dataFile, data)
	}
	if err != nil {
		return fmt.Errorf("persist state: %w", err)
	}
	s.state = next
	return nil
}

func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	// Sync the directory entry where supported. Rename has already committed.
	if parent, err := os.Open(dir); err == nil {
		_ = parent.Sync()
		_ = parent.Close()
	}
	return nil
}

func mac(key []byte, purpose, value string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (s *store) sign(purpose, value string) string {
	return mac(s.key, purpose, value)
}

func (s *store) aead() cipher.AEAD {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func (s *store) encrypt(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead().Seal(nil, nil, data, []byte("smtp-v1"))), nil
}

func (s *store) decrypt(value string, dst any) error {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return err
	}
	plain, err := s.aead().Open(nil, nil, data, []byte("smtp-v1"))
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

func (d *database) prune(now time.Time) {
	unix := now.Unix()
	maps.DeleteFunc(d.Codes, func(_ string, v authCode) bool { return max(v.Expires, v.Request.Expires) <= unix })
	maps.DeleteFunc(d.Access, func(_ string, v accessToken) bool { return v.Expires <= unix })
	maps.DeleteFunc(d.Refresh, func(_ string, v refreshToken) bool { return v.Expires <= unix })
	maps.DeleteFunc(d.Sessions, func(_ string, v int64) bool { return v <= unix })
	maps.DeleteFunc(d.Grants, func(_ string, v grant) bool { return v.Expires <= unix })
	maps.DeleteFunc(d.Clients, func(_ string, v oauthClient) bool { return v.Expires != 0 && v.Expires <= unix })
	maps.DeleteFunc(d.Sends, func(_ string, v sendRecord) bool {
		return v.Expires <= unix && d.Archives[v.Result.MessageID].MIME == ""
	})
	maps.DeleteFunc(d.Keys, func(_ string, v sendKey) bool { return v.Expires <= unix && d.Archives[v.Result.MessageID].MIME == "" })
	d.Rate = slices.DeleteFunc(d.Rate, func(t int64) bool { return t <= now.Add(-time.Minute).UnixNano() })
	d.History = slices.DeleteFunc(d.History, func(v historyEntry) bool { return v.At <= now.Add(-30*24*time.Hour).Unix() })
}
