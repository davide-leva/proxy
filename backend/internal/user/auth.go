package user

import (
	"strings"
	"time"

	"npm/internal/access"
	"npm/internal/database"
	"npm/internal/errs"
	"npm/internal/model"
	"npm/internal/token"
)

// VerifyPassword is exported.
func VerifyPassword(identity, secret string) error {
	_, err := authenticate(identity, secret)
	return err
}

func authenticate(identity, secret string) (*model.User, error) {
	identity = strings.ToLower(strings.TrimSpace(identity))
	q := database.DB().Where("is_deleted = 0 AND is_disabled = 0")
	if strings.Contains(identity, "@") {
		q = q.Where("email = ?", identity)
	} else {
		q = q.Where("username = ?", identity)
	}
	var row model.User
	if err := q.First(&row).Error; err != nil {
		// Keep the password check equally expensive for unknown identities.
		CheckPassword("", secret)
		return nil, errs.Auth("Invalid credentials", "error.invalid-auth")
	}
	if err := verifyUserPassword(row.ID, secret); err != nil {
		return nil, err
	}
	return &row, nil
}

func verifyUserPassword(id uint, secret string) error {
	var auth model.Auth
	err := database.DB().Where("user_id = ? AND type = ? AND is_deleted = 0", id, "password").First(&auth).Error
	if !CheckPassword(auth.Secret, secret) || err != nil {
		return errs.Auth("Invalid credentials", "error.invalid-auth")
	}
	return nil
}

// Login is exported.
func Login(in TokenRequest) (any, error) {
	if strings.TrimSpace(in.Identity) == "" || in.Secret == "" {
		return nil, errs.Validation("Invalid credentials")
	}
	row, err := authenticate(in.Identity, in.Secret)
	if err != nil {
		return nil, err
	}
	scope := in.Scope
	if scope == "" {
		scope = scopeUser
	}
	if scope != scopeUser && !contains([]string(row.Roles), scope) {
		return nil, errs.Auth("Invalid scope: "+scope, "")
	}
	return completeLogin(row.ID, scope, in.Expiry)
}

// LoginOIDC uses the same local second factor as a password login.
func LoginOIDC(id uint) (any, error) {
	return completeLogin(id, scopeUser, defaultExpiry)
}

func completeLogin(id uint, scope, expiry string) (any, error) {
	enabled, err := twoFAEnabled(id)
	if err != nil {
		return nil, err
	}
	if enabled {
		issued, err := token.Sign(id, []string{"2fa-challenge"}, "5m")
		if err != nil {
			return nil, err
		}
		return ChallengeResult{Requires2FA: true, ChallengeToken: issued.Token}, nil
	}
	if expiry == "" {
		expiry = defaultExpiry
	}
	return signUser(id, scope, expiry)
}

// Refresh is exported.
func Refresh(a *access.Access, expiry, scope string) (*TokenResult, error) {
	if a == nil || a.UserID == 0 {
		return nil, errs.Auth("Existing token contained invalid user data", "")
	}
	if expiry == "" {
		expiry = defaultExpiry
	}
	userID := a.UserID
	scopes := append([]string{}, a.Scope...)
	if scope != "" && contains(a.Scope, "admin") {
		scopes = []string{scope}
		if scope == "job-board" || scope == "worker" {
			userID = 0
		}
	}
	return signScopes(userID, scopes, expiry)
}

// Verify2FA is exported.
func Verify2FA(in TwoFARequest) (*TokenResult, error) {
	if in.ChallengeToken == "" || in.Code == "" {
		return nil, errs.Validation("Invalid 2FA payload")
	}
	if len(in.Code) < 6 || len(in.Code) > 8 {
		return nil, errs.Validation("Invalid verification code")
	}
	claims, err := token.Parse(in.ChallengeToken)
	if err != nil {
		return nil, errs.Auth("Invalid or expired challenge token", "")
	}
	if len(claims.Scope) == 0 || claims.Scope[0] != "2fa-challenge" {
		return nil, errs.Auth("Invalid challenge token", "")
	}
	if claims.Attrs.ID == 0 {
		return nil, errs.Auth("Invalid challenge token", "")
	}
	ok, err := verifyForLogin(claims.Attrs.ID, in.Code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errs.Auth("Invalid verification code", "error.invalid-2fa")
	}
	expiry := in.Expiry
	if expiry == "" {
		expiry = defaultExpiry
	}
	return signUser(claims.Attrs.ID, scopeUser, expiry)
}

func signUser(id uint, scope, expiry string) (*TokenResult, error) {
	if scope == "" {
		scope = scopeUser
	}
	return signScopes(id, []string{scope}, expiry)
}

func signScopes(id uint, scopes []string, expiry string) (*TokenResult, error) {
	if len(scopes) == 0 {
		scopes = []string{scopeUser}
	}
	if expiry == "" {
		expiry = defaultExpiry
	}
	issued, err := token.Sign(id, scopes, expiry)
	if err != nil {
		return nil, errs.Auth("Invalid expiry time: "+expiry, "")
	}
	return &TokenResult{
		Token:   issued.Token,
		Expires: issued.Expires.UTC().Format(time.RFC3339),
	}, nil
}

func nowUnix() int64 {
	return time.Now().Unix()
}
