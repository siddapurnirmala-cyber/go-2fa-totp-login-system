package totp

import (
	"encoding/base64"
	"totp-auth/internal/utils"

	"github.com/pquerna/otp/totp"
	"github.com/skip2/go-qrcode"
)

// GenerateSecret creates a new TOTP secret for a user.
// It returns the plain secret and the QR code as a base64 string.
func GenerateSecret(username string) (string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "GoTOTPApp",
		AccountName: username,
	})
	if err != nil {
		return "", "", err
	}

	// Convert the URI to QR code image
	var png []byte
	png, err = qrcode.Encode(key.URL(), qrcode.Medium, 256)
	if err != nil {
		return "", "", err
	}

	qrBase64 := base64.StdEncoding.EncodeToString(png)
	return key.Secret(), qrBase64, nil
}

// VerifyToken checks if the provided token is valid for the given secret.
// Why this is secure:
// 1. It uses HMAC-SHA1 as per RFC 6238.
// 2. We handle "clock drift" by allowing a small window around the current time.
func VerifyToken(secret, token string) bool {
	// Decrypt the secret before verifying
	plainSecret, err := utils.Decrypt(secret)
	if err != nil {
		return false
	}

	return totp.Validate(token, plainSecret)
}
