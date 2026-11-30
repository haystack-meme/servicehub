package main

// Web UI / API authentication.
//
// A fresh hub has no password: everything is open and the UI asks the user to
// set one. Once set, requests need either a session cookie (from the login
// form) or HTTP basic auth with the password (any username, handy for curl).
// The password is stored as a PBKDF2-SHA256 hash in auth.json. Session
// cookies are "<expiry>.<hmac>" signed with a per-password secret, so they
// survive hub restarts and all sessions end when the password changes.

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cookieName    = "servicehub_session"
	sessionTTL    = 30 * 24 * time.Hour
	pbkdf2Iter    = 600_000
	minPasswordLn = 8
)

type authFile struct {
	Salt   string `json:"salt"`
	Iter   int    `json:"iter"`
	Hash   string `json:"hash"`
	Secret string `json:"secret"` // HMAC key for session cookies
}

type Auth struct {
	path string
	mu   sync.RWMutex
	a    *authFile // nil = no password set

	failMu sync.Mutex
	fails  map[string][]time.Time // per-IP failed logins
}

func loadAuth(path string) (*Auth, error) {
	au := &Auth{path: path, fails: map[string][]time.Time{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return au, nil
	}
	if err != nil {
		return nil, err
	}
	var f authFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	au.a = &f
	return au, nil
}

func (au *Auth) isSet() bool {
	au.mu.RLock()
	defer au.mu.RUnlock()
	return au.a != nil
}

func (au *Auth) check(pw string) bool {
	au.mu.RLock()
	f := au.a
	au.mu.RUnlock()
	if f == nil {
		return false
	}
	salt, _ := base64.StdEncoding.DecodeString(f.Salt)
	want, _ := base64.StdEncoding.DecodeString(f.Hash)
	got, err := pbkdf2.Key(sha256.New, pw, salt, f.Iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func (au *Auth) setPassword(pw string) error {
	salt, secret := make([]byte, 16), make([]byte, 32)
	rand.Read(salt)
	rand.Read(secret)
	h, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	if err != nil {
		return err
	}
	f := &authFile{Salt: base64.StdEncoding.EncodeToString(salt), Iter: pbkdf2Iter,
		Hash: base64.StdEncoding.EncodeToString(h), Secret: base64.StdEncoding.EncodeToString(secret)}
	b, _ := json.MarshalIndent(f, "", "  ")
	tmp := au.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, au.path); err != nil {
		return err
	}
	au.mu.Lock()
	au.a = f
	au.mu.Unlock()
	return nil
}

func (au *Auth) sign(exp int64) string {
	au.mu.RLock()
	key, _ := base64.StdEncoding.DecodeString(au.a.Secret)
	au.mu.RUnlock()
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strconv.FormatInt(exp, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (au *Auth) validCookie(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil || !au.isSet() {
		return false
	}
	es, sig, ok := strings.Cut(c.Value, ".")
	exp, err := strconv.ParseInt(es, 10, 64)
	if !ok || err != nil || time.Now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(au.sign(exp)))
}

func (au *Auth) authorized(r *http.Request) bool {
	if !au.isSet() || au.validCookie(r) {
		return true
	}
	if _, p, ok := r.BasicAuth(); ok && !au.limited(r) {
		if au.check(p) {
			return true
		}
		au.fail(r)
	}
	return false
}

func (au *Auth) setSession(w http.ResponseWriter, r *http.Request) {
	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: strconv.FormatInt(exp, 10) + "." + au.sign(exp),
		Path: "/", MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
}

// Simple brute-force brake: max 10 failures per IP per 5 minutes.
func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (au *Auth) limited(r *http.Request) bool {
	au.failMu.Lock()
	defer au.failMu.Unlock()
	ip, cut := clientIP(r), time.Now().Add(-5*time.Minute)
	keep := au.fails[ip][:0]
	for _, t := range au.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	au.fails[ip] = keep
	return len(keep) >= 10
}

func (au *Auth) fail(r *http.Request) {
	au.failMu.Lock()
	au.fails[clientIP(r)] = append(au.fails[clientIP(r)], time.Now())
	au.failMu.Unlock()
	time.Sleep(500 * time.Millisecond)
}

// ---- handlers ----

func (au *Auth) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The UI shell and the auth endpoints are always reachable.
		if !strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/api/auth") {
			next.ServeHTTP(w, r)
			return
		}
		if !au.authorized(r) {
			writeJSON(w, 401, map[string]any{"ok": false, "error": "login required", "login": true})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (au *Auth) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]bool{"passwordSet": au.isSet(), "loggedIn": au.authorized(r)})
	})
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Password string }
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		if !au.isSet() {
			writeJSON(w, 400, errBody(errors.New("no password set")))
			return
		}
		if au.limited(r) {
			writeJSON(w, 429, errBody(errors.New("too many attempts; wait a few minutes")))
			return
		}
		if !au.check(body.Password) {
			au.fail(r)
			writeJSON(w, 401, errBody(errors.New("wrong password")))
			return
		}
		au.setSession(w, r)
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	// Set the first password (open while none is set) or change it (needs a
	// valid session/basic auth and the current password).
	mux.HandleFunc("POST /api/auth/password", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Current, New string }
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		if au.isSet() {
			if !au.authorized(r) {
				writeJSON(w, 401, errBody(errors.New("login required")))
				return
			}
			if au.limited(r) {
				writeJSON(w, 429, errBody(errors.New("too many attempts; wait a few minutes")))
				return
			}
			if !au.check(body.Current) {
				au.fail(r)
				writeJSON(w, 403, errBody(errors.New("current password is wrong")))
				return
			}
		}
		if len(body.New) < minPasswordLn {
			writeJSON(w, 400, errBody(fmt.Errorf("password must be at least %d characters", minPasswordLn)))
			return
		}
		if err := au.setPassword(body.New); err != nil {
			writeJSON(w, 500, errBody(err))
			return
		}
		au.setSession(w, r) // new secret invalidated old sessions; keep this one logged in
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
}
