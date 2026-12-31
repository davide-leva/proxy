// Package oidclogin authenticates existing local users through OpenID Connect.
package oidclogin

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"npm/internal/config"
	"npm/internal/database"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Settings struct {
	Enabled      bool   `json:"enabled"`
	Issuer       string `json:"issuer"`
	Origin       string `json:"origin"`
	ClientID     string `json:"client_id"`
	ProviderName string `json:"provider_name"`
}

type Update struct {
	Enabled      *bool   `json:"enabled"`
	Issuer       *string `json:"issuer"`
	Origin       *string `json:"origin"`
	ClientID     *string `json:"client_id"`
	ProviderName *string `json:"provider_name"`
	ClientSecret string  `json:"client_secret"`
}

type stored struct {
	Settings
	Revision string `json:"revision"`
	Secret   string `json:"secret"`
}

type record struct {
	ID     int    `gorm:"column:id;primaryKey;autoIncrement:false"`
	Config string `gorm:"column:config"`
}

func (record) TableName() string { return "oidc_config" }

func load(db *gorm.DB) (stored, error) {
	var row record
	var c stored
	result := db.Where("id = ?", 1).Limit(1).Find(&row)
	if result.Error != nil || result.RowsAffected == 0 {
		return c, result.Error
	}
	err := json.Unmarshal([]byte(row.Config), &c)
	return c, err
}

func Read() (Settings, bool, error) {
	c, err := load(database.DB())
	return c.Settings, c.Secret != "", err
}

func validURL(raw string, origin bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(raw, "?#") && (!origin || raw == "https://"+u.Host)
}

var invalid = errors.New("invalid OIDC configuration")

func Save(in Update) error {
	if in.Enabled == nil || in.Issuer == nil || in.ClientID == nil || in.Origin == nil {
		return invalid
	}
	c := stored{Settings: Settings{Enabled: *in.Enabled, Issuer: *in.Issuer, Origin: *in.Origin, ClientID: *in.ClientID}, Revision: rand.Text()}
	if in.ProviderName != nil {
		c.ProviderName = strings.TrimSpace(*in.ProviderName)
	}
	if len(c.Issuer) > 2048 || len(c.Origin) > 2048 || len(in.ClientSecret) > 4096 || len(c.ClientID) > 512 || len([]rune(c.ProviderName)) > 64 ||
		(c.Issuer != "" && !validURL(c.Issuer, false)) || (c.Origin != "" && !validURL(c.Origin, true)) {
		return invalid
	}
	db := database.DB()
	previous, err := load(db)
	if err != nil {
		return err
	}
	if in.ProviderName == nil {
		c.ProviderName = previous.ProviderName
	}
	if in.ClientSecret != "" {
		a, err := c.aead()
		if err != nil {
			return err
		}
		iv := make([]byte, a.NonceSize())
		rand.Read(iv)
		data := a.Seal(nil, iv, []byte(in.ClientSecret), nil)
		end := len(data) - a.Overhead()
		c.Secret = base64.StdEncoding.EncodeToString(append(append(iv, data[end:]...), data[:end]...))
	} else if c.Issuer == previous.Issuer && c.ClientID == previous.ClientID {
		c.Secret = previous.Secret
	}
	if c.Enabled && (c.Issuer == "" || c.Origin == "" || strings.TrimSpace(c.ClientID) == "" || c.Secret == "") {
		return invalid
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"config"})}).Create(&record{1, string(b)}).Error
}

// Match v2's JSON.stringify([issuer, client_id]) and AES-GCM wire format:
// base64(nonce || authentication tag || ciphertext).
func (c stored) pair() string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode([]string{c.Issuer, c.ClientID})
	return strings.TrimSuffix(b.String(), "\n")
}

func (c stored) aead() (cipher.AEAD, error) {
	if config.Current.Keys.Key == "" {
		return nil, invalid
	}
	key, err := hkdf.Key(sha256.New, []byte(config.Current.Keys.Key), []byte("npm-oidc"), c.pair(), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (c stored) decrypt() (string, error) {
	a, err := c.aead()
	if err != nil {
		return "", err
	}
	data, err := base64.StdEncoding.DecodeString(c.Secret)
	n := a.NonceSize()
	offset := n + a.Overhead()
	if err != nil || len(data) <= offset {
		return "", invalid
	}
	plain, err := a.Open(nil, data[:n], append(data[offset:], data[n:offset]...), nil)
	return string(plain), err
}
