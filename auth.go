package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

func (s Session) IsAdmin() bool {
	return s.Role == "admin"
}

const cookieName = "session_id"

var (
	sessions  = map[string]Session{}
	sessionMu sync.RWMutex
)

func newToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func startSession(w http.ResponseWriter, s Session) Session {
	token := newToken()
	s.CSRF = newToken()
	s.Expires = time.Now().Add(sessionTTL)
	sessionMu.Lock()
	sessions[token] = s
	sessionMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return s
}

func currentSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return Session{}, false
	}
	sessionMu.Lock() // a write lock: we may delete or extend the session
	defer sessionMu.Unlock()
	s, ok := sessions[c.Value]
	if !ok {
		return Session{}, false
	}
	if time.Now().After(s.Expires) {
		delete(sessions, c.Value)
		return Session{}, false
	}
	s.Expires = time.Now().Add(sessionTTL) // activity keeps the session alive
	sessions[c.Value] = s
	return s, true
}

func endSession(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err == nil {
		sessionMu.Lock()
		delete(sessions, c.Value)
		sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
}

func cleanupSessions() {
	for range time.Tick(time.Minute) {
		now := time.Now()
		sessionMu.Lock()
		for token, s := range sessions {
			if now.After(s.Expires) {
				delete(sessions, token)
			}
		}
		sessionMu.Unlock()
	}
}

// middleware
type protectedHandler func(w http.ResponseWriter, r *http.Request, s Session)

func requireAdmin(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := currentSession(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		// 403 forbidden access
		if !s.IsAdmin() {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}

		next(w, r, s)
	}
}

func csrfOK(r *http.Request, s Session) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.PostFormValue("csrf")
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

// requireLogin: not logged in -> redirect to /login. A POST without the
// right CSRF token is refused.
func requireLogin(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := currentSession(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !csrfOK(r, s) {
			http.Error(w, "403 - Invalid or missing CSRF token.",
				http.StatusForbidden)
			return
		}
		next(w, r, s)
	}
}

type Session struct {
	UserID   int
	Username string
	Role     string
	CSRF     string    // secret that every state-changing request must send back
	Expires  time.Time // idle timeout: pushed forward on every request
}

// A session that is not used for this long is forgotten.
var sessionTTL = 30 * time.Minute
