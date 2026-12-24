package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dirnei/wirt/internal/auth"
	"github.com/dirnei/wirt/internal/store"
)

// The API is read-only and never returns private keys or configs.

func (s *Server) requireToken(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || s.opts.APIToken == "" || !auth.SameToken(token, s.opts.APIToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wirt"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong API token"})
			return
		}
		h(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

type apiUser struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Profiles []string `json:"allowedProfiles"`
	Devices  int      `json:"devices"`
}

type apiDevice struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	User          string     `json:"user"`
	UserID        int64      `json:"userId"`
	Profile       string     `json:"profile"`
	Address       string     `json:"address"`
	PublicKey     string     `json:"publicKey"`
	ConfigChanged bool       `json:"configChanged"`
	LastHandshake *time.Time `json:"lastHandshake"`
	RxBytes       int64      `json:"rxBytes"`
	TxBytes       int64      `json:"txBytes"`
	Endpoint      string     `json:"endpoint,omitempty"`
}

type apiProfile struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Range       string   `json:"range"`
	AllowedIPs  []string `json:"allowedIPs"`
	DNS         []string `json:"dns"`
	MTU         int      `json:"mtu"`
}

func (s *Server) apiUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.svc.Users(r.Context())
	if err != nil {
		s.apiError(w, err)
		return
	}
	ds, err := s.svc.Devices(r.Context())
	if err != nil {
		s.apiError(w, err)
		return
	}
	count := map[int64]int{}
	for _, d := range ds {
		count[d.UserID]++
	}
	out := make([]apiUser, 0, len(users))
	for _, u := range users {
		ps := u.Profiles
		if ps == nil {
			ps = []string{}
		}
		out = append(out, apiUser{ID: u.ID, Name: u.Name, Profiles: ps, Devices: count[u.ID]})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) toAPI(ds []store.Device) ([]apiDevice, error) {
	views, err := s.withStatus(ds)
	if err != nil {
		return nil, err
	}
	out := make([]apiDevice, 0, len(views))
	for _, v := range views {
		if v.State != store.StateActive {
			continue
		}
		a := apiDevice{ID: v.ID, Name: v.Name, User: v.UserName, UserID: v.UserID, Profile: v.Profile,
			Address: v.Address.String(), PublicKey: v.PublicKey, ConfigChanged: v.ConfigChanged,
			RxBytes: v.Peer.RxBytes, TxBytes: v.Peer.TxBytes, Endpoint: v.Peer.Endpoint}
		if !v.Peer.LastHandshake.IsZero() {
			t := v.Peer.LastHandshake.UTC()
			a.LastHandshake = &t
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Server) apiDevices(w http.ResponseWriter, r *http.Request) {
	ds, err := s.svc.Devices(r.Context())
	if err != nil {
		s.apiError(w, err)
		return
	}
	out, err := s.toAPI(ds)
	if err != nil {
		s.apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	d, err := s.svc.Device(r.Context(), id)
	if err != nil {
		s.apiError(w, err)
		return
	}
	out, err := s.toAPI([]store.Device{d})
	if err != nil {
		s.apiError(w, err)
		return
	}
	if len(out) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, out[0])
}

func (s *Server) apiProfiles(w http.ResponseWriter, r *http.Request) {
	ps := s.svc.Profiles()
	out := make([]apiProfile, 0, len(ps))
	for _, p := range ps {
		a := apiProfile{Name: p.Name, Description: p.Description, Range: p.Range.String(), MTU: p.MTU, AllowedIPs: []string{}, DNS: []string{}}
		for _, x := range p.AllowedIPs {
			a.AllowedIPs = append(a.AllowedIPs, x.String())
		}
		for _, x := range p.DNS {
			a.DNS = append(a.DNS, x.String())
		}
		out = append(out, a)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiError(w http.ResponseWriter, err error) {
	if err == store.ErrNotFound {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	s.log.Error("api", "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}
