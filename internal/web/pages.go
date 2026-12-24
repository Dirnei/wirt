package web

import (
	"net/http"
	"net/netip"
	"strconv"

	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
)

// userRow is a user with its device counts for the list.
type userRow struct {
	store.User
	Devices   int
	Connected int
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, http.StatusOK, "")
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, msg string) {
	users, err := s.svc.Users(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	ds, err := s.svc.Devices(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	views, statusErr := s.withStatus(ds)
	byUser := map[int64][]deviceView{}
	for _, v := range views {
		byUser[v.UserID] = append(byUser[v.UserID], v)
	}
	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		rows = append(rows, userRow{User: u, Devices: len(byUser[u.ID]), Connected: connected(byUser[u.ID])})
	}
	data := map[string]any{"Users": rows, "Error": msg}
	if statusErr != nil {
		data["StatusError"] = statusErr.Error()
	}
	s.render(w, r, status, "users", data)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	id, err := s.svc.CreateUser(r.Context(), r.PostFormValue("name"))
	if err != nil {
		s.fail(w, r, err, func(msg string) { s.renderUsers(w, r, http.StatusUnprocessableEntity, msg) })
		return
	}
	redirect(w, r, "/users/"+strconv.FormatInt(id, 10))
}

func (s *Server) userPage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderUser(w, r, id, http.StatusOK, "")
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, id int64, status int, msg string) {
	u, ds, err := s.svc.User(r.Context(), id)
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	views, statusErr := s.withStatus(ds)
	data := map[string]any{
		"User":      u,
		"Devices":   views,
		"Connected": connected(views),
		"Profiles":  s.svc.Profiles(),
		"Error":     msg,
	}
	if statusErr != nil {
		data["StatusError"] = statusErr.Error()
	}
	s.render(w, r, status, "user", data)
}

func (s *Server) userAction(w http.ResponseWriter, r *http.Request, do func(id int64) error, then func(id int64) string) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := do(id); err != nil {
		s.fail(w, r, err, func(msg string) { s.renderUser(w, r, id, http.StatusUnprocessableEntity, msg) })
		return
	}
	redirect(w, r, then(id))
}

func userURL(id int64) string { return "/users/" + strconv.FormatInt(id, 10) }

func (s *Server) renameUser(w http.ResponseWriter, r *http.Request) {
	s.userAction(w, r, func(id int64) error { return s.svc.RenameUser(r.Context(), id, r.PostFormValue("name")) }, userURL)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	s.userAction(w, r, func(id int64) error { return s.svc.DeleteUser(r.Context(), id) }, func(int64) string { return "/users" })
}

func (s *Server) setUserProfiles(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	s.userAction(w, r, func(id int64) error { return s.svc.SetUserProfiles(r.Context(), id, r.PostForm["profile"]) }, userURL)
}

func (s *Server) devicesPage(w http.ResponseWriter, r *http.Request) {
	users, err := s.svc.Users(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	ds, err := s.svc.Devices(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	views, statusErr := s.withStatus(ds)
	var changed []deviceView
	for _, v := range views {
		if v.ConfigChanged {
			changed = append(changed, v)
		}
	}
	data := map[string]any{"HasUsers": len(users) > 0, "Devices": views, "Connected": connected(views), "Changed": changed}
	if statusErr != nil {
		data["StatusError"] = statusErr.Error()
	}
	s.render(w, r, http.StatusOK, "devices", data)
}

// newDevice is what was entered on the page that adds a device.
type newDevice struct {
	User          int64
	Name, Profile string
}

// profileChoice is a profile on that page. Next is invalid when the profile is full.
type profileChoice struct {
	profiles.Profile
	Next netip.Addr
}

func (s *Server) newDevicePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, _ := strconv.ParseInt(q.Get("user"), 10, 64)
	s.renderNewDevice(w, r, newDevice{User: id, Name: q.Get("name"), Profile: q.Get("profile")}, http.StatusOK, "")
}

func (s *Server) renderNewDevice(w http.ResponseWriter, r *http.Request, in newDevice, status int, msg string) {
	users, err := s.svc.Users(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	data := map[string]any{"Users": users, "Error": msg}
	if len(users) > 0 {
		user := users[0]
		for _, u := range users {
			if u.ID == in.User {
				user = u
			}
		}
		allowed := s.svc.AllowedProfiles(user)
		next, err := s.svc.NextFree(r.Context(), allowed)
		if err != nil {
			s.fail(w, r, err, nil)
			return
		}
		// Keep the entered profile if it can still be chosen, else offer the first that can.
		in.User = user.ID
		if _, ok := next[in.Profile]; !ok {
			in.Profile = ""
		}
		choices := make([]profileChoice, 0, len(allowed))
		for _, p := range allowed {
			choices = append(choices, profileChoice{Profile: p, Next: next[p.Name]})
			if in.Profile == "" && next[p.Name].IsValid() {
				in.Profile = p.Name
			}
		}
		data["Choices"] = choices
	}
	data["In"] = in
	s.render(w, r, status, "new", data)
}

func (s *Server) addDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PostFormValue("user"), 10, 64)
	in := newDevice{User: id, Name: r.PostFormValue("name"), Profile: r.PostFormValue("profile")}
	d, err := s.svc.AddDevice(r.Context(), in.User, in.Name, in.Profile)
	if err != nil {
		s.fail(w, r, err, func(msg string) { s.renderNewDevice(w, r, in, http.StatusUnprocessableEntity, msg) })
		return
	}
	redirect(w, r, deviceURL(d.ID))
}

func deviceURL(id int64) string { return "/devices/" + strconv.FormatInt(id, 10) }

func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderDevice(w, r, id, http.StatusOK, "")
}

func (s *Server) renderDevice(w http.ResponseWriter, r *http.Request, id int64, status int, msg string) {
	d, err := s.svc.Device(r.Context(), id)
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	u, _, err := s.svc.User(r.Context(), d.UserID)
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	views, statusErr := s.withStatus([]store.Device{d})
	data := map[string]any{"User": u, "Device": views[0], "Allowed": s.svc.AllowedProfiles(u), "Error": msg}
	if statusErr != nil {
		data["StatusError"] = statusErr.Error()
	}
	s.render(w, r, status, "device", data)
}

func (s *Server) deviceAction(w http.ResponseWriter, r *http.Request, do func(id int64) error, then func(id int64) string) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := do(id); err != nil {
		s.fail(w, r, err, func(msg string) { s.renderDevice(w, r, id, http.StatusUnprocessableEntity, msg) })
		return
	}
	redirect(w, r, then(id))
}

func (s *Server) renameDevice(w http.ResponseWriter, r *http.Request) {
	s.deviceAction(w, r, func(id int64) error { return s.svc.RenameDevice(r.Context(), id, r.PostFormValue("name")) }, deviceURL)
}

func (s *Server) moveDevice(w http.ResponseWriter, r *http.Request) {
	s.deviceAction(w, r, func(id int64) error { return s.svc.MoveDevice(r.Context(), id, r.PostFormValue("profile")) }, deviceURL)
}

func (s *Server) renewDevice(w http.ResponseWriter, r *http.Request) {
	s.deviceAction(w, r, func(id int64) error { return s.svc.RenewKeys(r.Context(), id) }, deviceURL)
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	var userID int64
	s.deviceAction(w, r, func(id int64) error {
		d, err := s.svc.Device(r.Context(), id)
		if err != nil {
			return err
		}
		userID = d.UserID
		return s.svc.RemoveDevice(r.Context(), id)
	}, func(int64) string { return userURL(userID) })
}

func (s *Server) downloadConfig(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	cfg, name, err := s.svc.Config(r.Context(), id)
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(cfg))
}

func (s *Server) qrCode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	cfg, _, err := s.svc.Config(r.Context(), id)
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	png, err := devices.QRCode(cfg)
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(png)
}

// mapCell is one address on the map of the tunnel network.
type mapCell struct {
	X, Y  int
	Class string
}

// Size of the map's cells and of the grid they sit in.
const (
	mapColumns = 64
	mapStepX   = 16
	mapStepY   = 22
)

func (s *Server) profilesPage(w http.ResponseWriter, r *http.Request) {
	sp, err := s.svc.AddressSpace(r.Context())
	if err != nil {
		s.fail(w, r, err, nil)
		return
	}
	cells := make([]mapCell, 0, len(sp.Addresses))
	for i, a := range sp.Addresses {
		c := mapCell{X: i % mapColumns * mapStepX, Y: i / mapColumns * mapStepY}
		switch a.Kind {
		case devices.AddressReserved:
			c.Class = "cell-reserved"
		case devices.AddressDevice:
			c.Class = "cell-device " + s.profileClass(a.Profile)
		case devices.AddressFree:
			c.Class = "cell-free " + s.profileClass(a.Profile)
		default:
			c.Class = "cell-unused"
		}
		cells = append(cells, c)
	}
	rows := (len(cells) + mapColumns - 1) / mapColumns
	s.render(w, r, http.StatusOK, "profiles", map[string]any{
		"Space": sp, "Cells": cells, "MapWidth": mapColumns * mapStepX, "MapHeight": rows * mapStepY, "MapColumns": mapColumns,
	})
}
