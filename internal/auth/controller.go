package auth

import (
	"context"
	"fmt"
	"net/http"
	"time"
	"totp-auth/internal/database"
	"totp-auth/internal/models"
	"totp-auth/internal/totp"
	"totp-auth/internal/utils"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var ctx = context.Background()

type RegisterRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type TOTPVerifyRequest struct {
	UserID      uint   `json:"user_id" binding:"required"`
	Token       string `json:"token" binding:"required"`
	ChallengeID string `json:"challenge_id" binding:"required"`
}

// Register creates a new user account.
func Register(c *gin.Context) {
	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	hashedPassword, _ := utils.HashPassword(req.Password)

	user := models.User{
		Username: req.Username,
		Password: hashedPassword,
	}

	if err := database.DB.Create(&user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not create user"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Registration successful", "user_id": user.ID})
}

// LoginPhase1 verifies username and password.
func LoginPhase1(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var user models.User
	if err := database.DB.Where("username = ?", req.Username).First(&user).Error; err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	if !utils.CheckPasswordHash(req.Password, user.Password) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	// If 2FA is enabled, generate a challenge ID
	if user.Is2FAEnabled {
		challengeID := uuid.New().String()
		
		// Store challenge in Redis with a 5-minute expiry
		// Key format: challenge:auth:<id>
		key := fmt.Sprintf("challenge:auth:%s", challengeID)
		err := database.RDB.Set(ctx, key, user.ID, 5*time.Minute).Err()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
			return
		}

		c.JSON(http.StatusAccepted, gin.H{
			"message":      "2FA required",
			"user_id":      user.ID,
			"challenge_id": challengeID,
			"next_step":    "/totp/verify-login",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Login successful (2FA not enabled)"})
}

// SetupTOTP generates a secret for an existing user.
func SetupTOTP(c *gin.Context) {
	var req struct {
		UserID uint `json:"user_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var user models.User
	if err := database.DB.First(&user, req.UserID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	plainSecret, qrBase64, err := totp.GenerateSecret(user.Username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate TOTP"})
		return
	}

	// Encrypt the secret before storing it!
	encryptedSecret, _ := utils.Encrypt(plainSecret)
	user.TOTPSecret = encryptedSecret
	database.DB.Save(&user)

	c.JSON(http.StatusOK, gin.H{
		"secret":    plainSecret, // Show once for manual entry
		"qr_code":   qrBase64,    // Return as base64 for display
		"instructions": "Scan the QR code with Google Authenticator and then call /api/totp/verify-setup to enable MFA",
	})
}

// VerifySetup enables 2FA if the token is correct.
func VerifySetup(c *gin.Context) {
	var req struct {
		UserID uint   `json:"user_id" binding:"required"`
		Token  string `json:"token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var user models.User
	if err := database.DB.First(&user, req.UserID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	if totp.VerifyToken(user.TOTPSecret, req.Token) {
		user.Is2FAEnabled = true
		database.DB.Save(&user)
		c.JSON(http.StatusOK, gin.H{"message": "2FA successfully enabled"})
	} else {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
	}
}

// LoginPhase2 finalizes login with TOTP.
func LoginPhase2(c *gin.Context) {
	var req TOTPVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 1. Verify and consume the challenge ID
	key := fmt.Sprintf("challenge:auth:%s", req.ChallengeID)
	storedUserID, err := database.RDB.Get(ctx, key).Uint64()
	if err == redis.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired challenge"})
		return
	} else if uint(storedUserID) != req.UserID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Challenge mismatch"})
		return
	}
	// Consume challenge immediately (Prevents replay of the challenge itself)
	database.RDB.Del(ctx, key)

	// 2. Anti-Replay: Check if this TOKEN was used recently
	// This prevents an attacker from using the same 6-digit code twice within 30s.
	replayKey := fmt.Sprintf("otp:used:%d:%s", req.UserID, req.Token)
	exists, _ := database.RDB.Exists(ctx, replayKey).Result()
	if exists > 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Token already used"})
		return
	}

	var user models.User
	if err := database.DB.First(&user, req.UserID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	// 3. Verify the TOTP token
	if totp.VerifyToken(user.TOTPSecret, req.Token) {
		// Mark token as used for 60 seconds (covers the drift window)
		database.RDB.Set(ctx, replayKey, "1", 60*time.Second)

		c.JSON(http.StatusOK, gin.H{"message": "Login successful", "user": user.Username})
	} else {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid 2FA token"})
	}
}
