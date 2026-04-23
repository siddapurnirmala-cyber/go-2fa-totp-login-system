package models

import "gorm.io/gorm"

// User represents a user in our system.
// Note the TOTPSecret field which will store the encrypted secret.
type User struct {
	gorm.Model
	Username     string `gorm:"uniqueIndex;not null"`
	Password     string `gorm:"not null"` // This will be the Hashed password
	TOTPSecret   string // Encrypted TOTP secret
	Is2FAEnabled bool   `gorm:"default:false"`
}
