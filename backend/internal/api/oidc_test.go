package api

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"npm/internal/database"
	"npm/internal/model"
	"npm/internal/token"
	"npm/internal/types"

	"github.com/golang-jwt/jwt/v5"
)

func TestOIDC(t *testing.T) {
	openDB(t)
	db := database.DB()
	account := model.User{CreatedOn: types.Now(), ModifiedOn: types.Now(), Email: "admin@example.org", Roles: []string{"admin"}}
	if err := db.Create(&account).Error; err != nil {
		t.Fatal(err)
	}
	admin, err := token.Sign(account.ID, []string{"user"}, "1h")
	if err != nil {
		t.Fatal(err)
	}
	if res := do(t, "GET", "/oidc/config", "", nil); res.Code == 200 {
		t.Fatal("anonymous configuration access")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	secret := rand.Text()
	const origin = "https://panel.example.org"
	type grant struct {
		nonce, challenge, subject string
		verified                  bool
	}
	grants := make(chan grant, 1)
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	prev := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	defer func() { http.DefaultTransport = prev }()
	respond := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(data); err != nil {
			t.Error(err)
		}
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		respond(w, map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		enc := base64.RawURLEncoding.EncodeToString
		respond(w, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		g := <-grants
		name, password, ok := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || name != "panel" || password != secret || r.FormValue("redirect_uri") != origin+"/login" || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			t.Error("wrong credentials, redirect URI or PKCE verifier")
		}
		now := time.Now()
		claims := jwt.MapClaims{"sub": g.subject, "iss": srv.URL, "aud": "panel", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": g.nonce, "email": account.Email, "email_verified": g.verified}
		signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
		if err != nil {
			t.Error(err)
		}
		respond(w, map[string]string{"access_token": rand.Text(), "token_type": "Bearer", "id_token": signed})
	})
	input := map[string]any{"issuer": srv.URL, "origin": origin, "enabled": true, "provider_name": "Example", "client_id": "panel", "client_secret": secret}
	for _, method := range []string{"PUT", "GET"} {
		res := do(t, method, "/oidc/config", admin.Token, input)
		if res.Code != 200 || strings.Contains(res.Body.String(), secret) || !strings.Contains(res.Body.String(), `"has_secret":true`) {
			t.Fatalf("config %s %d %s", method, res.Code, strings.ReplaceAll(res.Body.String(), secret, "***"))
		}
	}
	post := func(path string, data any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(data)
		req := httptest.NewRequest("POST", "/oidc/"+path, bytes.NewReader(b))
		req.Header.Set("Origin", origin)
		res := httptest.NewRecorder()
		Router().ServeHTTP(res, req)
		return res
	}
	attempt := func(subject string, verified bool, wrongNonce bool, want int) string {
		t.Helper()
		res := post("start", nil)
		var start map[string]string
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &start) != nil {
			t.Fatal(res.Code, res.Body.String())
		}
		u, err := url.Parse(start["url"])
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		nonce := q.Get("nonce")
		if wrongNonce {
			nonce = "wrong"
		}
		grants <- grant{nonce, q.Get("code_challenge"), subject, verified}
		body := map[string]string{"handle": start["handle"], "query": "?code=test&state=" + q.Get("state")}
		res = post("finish", body)
		if res.Code != want {
			t.Fatalf("finish %d, want %d", res.Code, want)
		}
		if post("finish", body).Code == 200 {
			t.Fatal("callback replay")
		}
		return res.Body.String()
	}
	attempt("one", false, false, 400)
	attempt("one", true, true, 400)
	if !strings.Contains(attempt("one", true, false, 200), `"token":`) {
		t.Fatal("missing token")
	}
	attempt("other", true, false, 400)
	auth := model.Auth{CreatedOn: types.Now(), ModifiedOn: types.Now(), UserID: account.ID, Type: "password", Meta: map[string]any{"totp_enabled": true}}
	if err := db.Create(&auth).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(attempt("one", true, false, 200), `"requires_2fa":true`) {
		t.Fatal("missing second factor")
	}
	if err := db.Model(&account).Update("is_disabled", 1).Error; err != nil {
		t.Fatal(err)
	}
	attempt("one", true, false, 400)
}
