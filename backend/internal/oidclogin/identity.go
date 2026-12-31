package oidclogin

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"npm/internal/database"
	"npm/internal/model"

	"gorm.io/gorm"
)

type link struct {
	Provider string `gorm:"column:provider"`
	Subject  string `gorm:"column:subject"`
	UserID   uint   `gorm:"column:user_id"`
}

func (link) TableName() string { return "oidc_identity" }

func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func (c stored) resolve(email, subject string) (uint, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || subject == "" {
		return 0, invalid
	}
	var id uint
	err := database.DB().Transaction(func(tx *gorm.DB) error {
		current, err := load(tx)
		if err != nil || !current.Enabled || current.Revision != c.Revision {
			return invalid
		}
		var users []model.User
		if err := tx.Select("id", "email").Where("email = ? AND is_deleted = 0 AND is_disabled = 0", email).Limit(2).Find(&users).Error; err != nil {
			return err
		}
		if len(users) != 1 || strings.ToLower(users[0].Email) != email {
			return invalid
		}
		id = users[0].ID
		// Both the subject and the account are unique within this issuer/client pair.
		key := link{digest(c.pair()), digest(subject), id}
		return tx.Where(key).FirstOrCreate(&link{}, key).Error
	})
	return id, err
}
