package api

import (
	"net/http"

	"npm/internal/access"
	"npm/internal/api/httpx"
	"npm/internal/errs"
	"npm/internal/oidclogin"
	"npm/internal/ratelimit"
	"npm/internal/user"

	"github.com/go-chi/chi/v5"
)

func registerOIDC(r chi.Router) {
	r.Get("/oidc/status", oidcStatus)
	r.Get("/oidc/config", authed(oidcConfig))
	r.Put("/oidc/config", authed(oidcConfig))
	r.With(ratelimit.OIDC).Post("/oidc/start", oidcStart)
	r.With(ratelimit.OIDC).Post("/oidc/finish", oidcFinish)
}

func oidcStatus(w http.ResponseWriter, r *http.Request) {
	c, _, err := oidclogin.Read()
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if !c.Enabled {
		c = oidclogin.Settings{}
	}
	httpx.OK(w, map[string]any{"enabled": c.Enabled, "origin": c.Origin, "provider_name": c.ProviderName})
}

func oidcConfig(w http.ResponseWriter, r *http.Request, a *access.Access) {
	permission := "settings:get"
	if r.Method == http.MethodPut {
		permission = "settings:update"
	}
	if err := a.Can(permission); err != nil {
		writeErr(w, r, err)
		return
	}
	if r.Method == http.MethodPut {
		var in oidclogin.Update
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		if decode(r, &in) != nil {
			writeErr(w, r, errs.Validation("Invalid OIDC configuration"))
			return
		}
		if err := oidclogin.Save(in); err != nil {
			writeErr(w, r, errs.Validation("Invalid OIDC configuration"))
			return
		}
	}
	c, hasSecret, err := oidclogin.Read()
	if err != nil {
		writeErr(w, r, err)
		return
	}
	httpx.OK(w, struct {
		oidclogin.Settings
		HasSecret bool `json:"has_secret"`
	}{c, hasSecret})
}

func oidcStart(w http.ResponseWriter, r *http.Request) {
	data, err := oidclogin.Start(r.Context(), r.Header.Get("Origin"))
	if err != nil {
		writeErr(w, r, errs.Auth("OIDC sign-in failed", ""))
		return
	}
	httpx.OK(w, data)
}

func oidcFinish(w http.ResponseWriter, r *http.Request) {
	var in oidclogin.Callback
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	if err := decode(r, &in); err != nil {
		writeErr(w, r, err)
		return
	}
	id, err := oidclogin.Finish(r.Context(), r.Header.Get("Origin"), in)
	if err == nil {
		result, err := user.LoginOIDC(id)
		if err == nil {
			httpx.OK(w, result)
			return
		}
	}
	writeErr(w, r, errs.Auth("OIDC sign-in failed", ""))
}
