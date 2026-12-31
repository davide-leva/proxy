package oidclogin

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"npm/internal/database"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Callback struct {
	Handle string `json:"handle"`
	Query  string `json:"query"`
}

type transaction struct {
	revision, state, nonce, verifier string
	expires                          time.Time
	provider                         *oidc.Provider
}

var pending = struct {
	sync.Mutex
	entries map[string]transaction
}{entries: make(map[string]transaction)}

func remember(t transaction) (string, error) {
	pending.Lock()
	defer pending.Unlock()
	for k, v := range pending.entries {
		if time.Now().After(v.expires) {
			delete(pending.entries, k)
		}
	}
	if len(pending.entries) >= 1000 {
		return "", errors.New("too many pending logins")
	}
	handle := rand.Text()
	pending.entries[handle] = t
	return handle, nil
}

func consume(handle string) transaction {
	pending.Lock()
	defer pending.Unlock()
	t := pending.entries[handle]
	delete(pending.entries, handle)
	return t
}

func active(origin string) (stored, error) {
	c, err := load(database.DB())
	if err != nil || !c.Enabled || origin == "" || origin != c.Origin {
		return stored{}, invalid
	}
	return c, nil
}

func (c stored) client(p *oidc.Provider) oauth2.Config {
	ep := p.Endpoint()
	ep.AuthStyle = oauth2.AuthStyleInHeader
	return oauth2.Config{ClientID: c.ClientID, Endpoint: ep, RedirectURL: c.Origin + "/login", Scopes: []string{oidc.ScopeOpenID, "email"}}
}

// Keep discovery, key retrieval and token requests on HTTPS. Never forward
// authorization codes or credentials to a redirect target.
var client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func Start(ctx context.Context, origin string) (map[string]string, error) {
	c, err := active(origin)
	if err != nil {
		return nil, err
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, client), c.Issuer)
	if err != nil {
		return nil, err
	}
	var meta struct {
		Keys string `json:"jwks_uri"`
	}
	cfg := c.client(p)
	if p.Claims(&meta) != nil || !validEndpoint(meta.Keys) || !validEndpoint(cfg.Endpoint.AuthURL) || !validEndpoint(cfg.Endpoint.TokenURL) {
		return nil, invalid
	}
	t := transaction{revision: c.Revision, state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(), expires: time.Now().Add(5 * time.Minute), provider: p}
	handle, err := remember(t)
	if err != nil {
		return nil, err
	}
	redirect := cfg.AuthCodeURL(t.state, oidc.Nonce(t.nonce), oauth2.S256ChallengeOption(t.verifier))
	return map[string]string{"url": redirect, "handle": handle}, nil
}

func validEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

type profile struct {
	Email           string `json:"email"`
	Verified        *bool  `json:"email_verified"`
	AuthorizedParty string `json:"azp"`
}

func Finish(ctx context.Context, origin string, in Callback) (uint, error) {
	c, err := active(origin)
	if err != nil {
		return 0, err
	}
	t := consume(in.Handle)
	if t.revision != c.Revision || time.Now().After(t.expires) || len(in.Query) > 16384 {
		return 0, invalid
	}
	q, err := url.ParseQuery(strings.TrimPrefix(in.Query, "?"))
	if err != nil || q.Has("error") || len(q["state"]) != 1 || q.Get("state") != t.state || len(q["code"]) != 1 || q.Get("code") == "" ||
		(q.Has("iss") && (len(q["iss"]) != 1 || q.Get("iss") != c.Issuer)) {
		return 0, invalid
	}
	ctx = oidc.ClientContext(ctx, client)
	cfg := c.client(t.provider)
	cfg.ClientSecret, err = c.decrypt()
	if err != nil {
		return 0, err
	}
	tokens, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(t.verifier))
	if err != nil {
		return 0, err
	}
	raw, _ := tokens.Extra("id_token").(string)
	verifier := t.provider.Verifier(&oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256}})
	id, err := verifier.Verify(ctx, raw)
	if err != nil || id.Nonce != t.nonce || id.IssuedAt.IsZero() || id.Subject == "" {
		return 0, invalid
	}
	var claims profile
	if id.Claims(&claims) != nil || (claims.AuthorizedParty != "" && claims.AuthorizedParty != c.ClientID) || (len(id.Audience) > 1 && claims.AuthorizedParty == "") {
		return 0, invalid
	}
	if claims.Email == "" || claims.Verified == nil {
		if !validEndpoint(t.provider.UserInfoEndpoint()) {
			return 0, invalid
		}
		info, err := t.provider.UserInfo(ctx, oauth2.StaticTokenSource(tokens))
		claims = profile{}
		if err != nil || info.Subject != id.Subject || info.Claims(&claims) != nil {
			return 0, invalid
		}
	}
	if claims.Verified == nil || !*claims.Verified {
		return 0, invalid
	}
	return c.resolve(claims.Email, id.Subject)
}
