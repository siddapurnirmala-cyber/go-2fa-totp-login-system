package main

import (
	"log"
	"totp-auth/api/routes"
	"totp-auth/internal/database"

	"github.com/gin-gonic/gin"
)

func main() {
	// Initialize Database
	database.InitDB()
	database.InitRedis()

	// Initialize Router
	r := gin.Default()

	// Serve Static Files (Demo Page)
	r.StaticFile("/", "web/index.html")
	r.StaticFile("/viewer", "web/qr_viewer.html")

	// Setup Routes
	routes.SetupRoutes(r)

	// Run the server
	log.Println("Server starting on :8091...")
	if err := r.Run(":8091"); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
