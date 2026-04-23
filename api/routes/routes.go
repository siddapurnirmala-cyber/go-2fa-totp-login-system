package routes

import (
	"totp-auth/internal/auth"

	"github.com/gin-gonic/gin"
)

// SetupRoutes registers all the API endpoints.
func SetupRoutes(r *gin.Engine) {
	api := r.Group("/api")
	{
		api.POST("/register", auth.Register)
		api.POST("/login", auth.LoginPhase1)
		
		// TOTP endpoints
		api.POST("/totp/setup", auth.SetupTOTP)
		api.POST("/totp/verify-setup", auth.VerifySetup)
		api.POST("/totp/verify-login", auth.LoginPhase2)
	}
}
