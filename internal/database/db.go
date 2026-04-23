package database

import (
	"log"
	"totp-auth/internal/models"

	"github.com/glebarez/sqlite" // Pure Go SQLite driver
	"gorm.io/gorm"
)

var DB *gorm.DB

// InitDB initializes the SQLite database and performs auto-migration.
func InitDB() {
	var err error
	// Using "totp.db" as the database file. 
    // If you use gorm.io/driver/sqlite, it might require CGO.
    // Using github.com/glebarez/sqlite (modernc.org/sqlite) is better for portability.
	DB, err = gorm.Open(sqlite.Open("totp.db"), &gorm.Config{})
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}

	// Auto-create/update tables
	err = DB.AutoMigrate(&models.User{})
	if err != nil {
		log.Fatalf("Failed to migrate database: %v", err)
	}
}
