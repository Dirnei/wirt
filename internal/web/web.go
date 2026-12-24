// Package web serves Wirt's pages and its JSON API.
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dirnei/wirt/internal/auth"
	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/store"
	"github.com/dirnei/wirt/internal/wg"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// CookieName is the session cookie.
const CookieName = "wirt_session"

// Options configure the server.
type Options struct {
	APIToken     string
	SecureCookie bool
	Log          *slog.Logger
}

// Server is the HTTP side of Wirt.
type Server struct {
	svc   *devices.Service
	auth  *auth.Auth
	opts  Options
	log   *slog.Logger
	pages map[string]*template.Template
}

type ctxKey struct{}

// New returns the server.
func New(svc *devices.Service, a *auth.Auth, opts Options) (*Server, error) {
	s := &Server{svc: svc, auth: a, opts: opts, log: opts.Log, pages: map[string]*template.Template{}}
	if s.log == nil {
		s.log = slog.Default()
	}
	funcs := template.FuncMap{
		"ago":   ago,
		"bytes": humanBytes,
		"join":  strings.Join,
		"has": func(list []string, s string) bool {
			for _, x := range list {
				if x == s {
					return true
				}
			}
			return false
		},
		"profileClass": s.profileClass,
	}
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" || base == "partials" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", n)
		if err != nil {
			return nil, err
		}
		s.pages[base] = t
	}
	return s, nil
}

// Handler returns all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)

	page := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.requireLogin(h)) }
	page("POST /logout", s.logout)
	page("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/devices", http.StatusSeeOther) })
	page("GET /users", s.usersPage)
	page("POST /users", s.createUser)
	page("GET /users/{id}", s.userPage)
	page("POST /users/{id}/rename", s.renameUser)
	page("POST /users/{id}/delete", s.deleteUser)
	page("POST /users/{id}/profiles", s.setUserProfiles)
	page("GET /devices", s.devicesPage)
	page("POST /devices", s.addDevice)
	page("GET /devices/new", s.newDevicePage)
	page("GET /devices/{id}", s.devicePage)
	page("POST /devices/{id}/rename", s.renameDevice)
	page("POST /devices/{id}/move", s.moveDevice)
	page("POST /devices/{id}/renew", s.renewDevice)
	page("POST /devices/{id}/delete", s.deleteDevice)
	page("GET /devices/{id}/config", s.downloadConfig)
	page("GET /devices/{id}/qr.png", s.qrCode)
	page("GET /profiles", s.profilesPage)

	api := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.requireToken(h)) }
	api("GET /api/v1/users", s.apiUsers)
	api("GET /api/v1/devices", s.apiDevices)
	api("GET /api/v1/devices/{id}", s.apiDevice)
	api("GET /api/v1/profiles", s.apiProfiles)
	mux.Handle("/api/", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "the API is read-only"})
	}))
	return securityHeaders(mux)
}

// maxBody is far more than any of the forms needs.
const maxBody = 64 << 10

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h.ServeHTTP(w, r)
	})
}

// ---- login

func (s *Server) session(r *http.Request) (auth.Session, bool) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return auth.Session{}, false
	}
	sess, err := s.auth.Lookup(r.Context(), c.Value)
	return sess, err == nil
}

func (s *Server) requireLogin(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.session(r)
		if !ok {
			if r.Header.Get("HX-Request") != "" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			got := r.Header.Get("X-CSRF-Token")
			if got == "" {
				got = r.PostFormValue("csrf")
			}
			if !auth.SameToken(got, sess.CSRFToken) {
				http.Error(w, "the form has expired, reload the page", http.StatusForbidden)
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

func sessionOf(r *http.Request) auth.Session {
	s, _ := r.Context().Value(ctxKey{}).(auth.Session)
	return s
}

func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); ok {
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
		return
	}
	s.renderLogin(w, r, http.StatusOK, "", "")
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, name, msg string) {
	ready, err := s.auth.HasAdmin(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	s.render(w, r, status, "login", map[string]any{"Error": msg, "Name": name, "NoAdmin": !ready})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	sess, err := s.auth.Login(r.Context(), clientAddr(r), name, r.PostFormValue("password"), r.PostFormValue("code"))
	if err != nil {
		status, msg := http.StatusUnauthorized, auth.ErrBadLogin.Error()
		switch {
		case errors.Is(err, auth.ErrThrottled):
			status, msg = http.StatusTooManyRequests, err.Error()
		case !errors.Is(err, auth.ErrBadLogin):
			s.log.Error("login failed", "err", err)
			status, msg = http.StatusInternalServerError, "login is not possible right now"
		}
		s.log.Warn("failed login", "client", clientAddr(r))
		s.renderLogin(w, r, status, name, msg)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: sess.Token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.opts.SecureCookie,
		Expires: time.Now().Add(auth.SessionTTL),
	})
	s.log.Info("login", "admin", sess.Admin, "client", clientAddr(r))
	redirect(w, r, "/devices")
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		if err := s.auth.Logout(r.Context(), c.Value); err != nil {
			s.log.Error("logout", "err", err)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.opts.SecureCookie})
	redirect(w, r, "/login")
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.svc.Healthy(ctx); err != nil {
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Write([]byte("ok\n"))
}

// ---- rendering helpers

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, data map[string]any) {
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "no such page", http.StatusInternalServerError)
		return
	}
	if sess, ok := r.Context().Value(ctxKey{}).(auth.Session); ok {
		data["Session"] = sess
	}
	data["Page"] = page
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := t.Execute(w, data); err != nil {
		s.log.Error("template", "page", page, "err", err)
	}
}

// redirect answers a form post: a 303 for plain forms, HX-Redirect for htmx.
func redirect(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// fail shows a refusal on the page it came from, a missing row as 404, anything else as 500.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error, retry func(msg string)) {
	switch {
	case devices.IsUserError(err) && retry != nil:
		retry(err.Error())
	case devices.IsUserError(err):
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
	default:
		s.log.Error("request failed", "path", r.URL.Path, "err", err)
		http.Error(w, "something went wrong: "+err.Error(), http.StatusInternalServerError)
	}
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// profileColors is how many profile colours wirt.css has.
const profileColors = 6

// profileClass is the colour class of a profile, by its position in profiles.json.
func (s *Server) profileClass(name string) string {
	for i, p := range s.svc.Profiles() {
		if p.Name == name {
			return "p" + strconv.Itoa(i%profileColors)
		}
	}
	return ""
}

// deviceView is a device with its status for the pages.
type deviceView struct {
	store.Device
	Peer      wg.Peer
	Known     bool // the interface could be read
	Connected bool
}

// StatusText is the device's connection in words.
func (d deviceView) StatusText() string {
	switch {
	case !d.Known:
		return "Status unknown"
	case d.Connected:
		return "Connected, " + ago(d.Peer.LastHandshake)
	case d.Peer.LastHandshake.IsZero():
		return "Never connected"
	default:
		return "Last seen " + ago(d.Peer.LastHandshake)
	}
}

// withStatus adds the status to devices. When the interface cannot be read it returns the
// error and the devices with an unknown status.
func (s *Server) withStatus(ds []store.Device) ([]deviceView, error) {
	status, err := s.svc.Status()
	out := make([]deviceView, 0, len(ds))
	for _, d := range ds {
		p, ok := status[d.PublicKey]
		out = append(out, deviceView{Device: d, Peer: p, Known: err == nil,
			Connected: ok && !p.LastHandshake.IsZero() && time.Since(p.LastHandshake) < 3*time.Minute})
	}
	return out, err
}

func connected(ds []deviceView) (n int) {
	for _, d := range ds {
		if d.Connected {
			n++
		}
	}
	return n
}
