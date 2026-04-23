# Go TOTP 2FA Implementation

A production-ready implementation of Time-Based One-Time Password (TOTP) authentication using Go. This project demonstrates best practices for securing 2FA, including encrypted secret storage, session-based challenges, and anti-replay protection.

## 🚀 Features

- **2-Phase Login Flow**: Standard username/password verification followed by a mandatory TOTP challenge.
- **Secure Storage**: TOTP secrets are encrypted using **AES-GCM** before database storage.
- **Bcrypt Hashing**: Passwords are never stored in plain text.
- **Zero-Setup Redis**: Uses an embedded in-memory Redis (`miniredis`) for session management and token replay protection.
- **QR Code Generation**: Automatically generates Base64-encoded QR codes for easy enrollment in apps like Google Authenticator or Authy.
- **Demo UI**: Includes a built-in web dashboard to visualize the enrollment and login process.

## 🛠️ Technology Stack

- **Language**: Go (Golang)
- **Framework**: [Gin Gonic](https://github.com/gin-gonic/gin)
- **Database**: SQLite (via [GORM](https://gorm.io/))
- **Caching**: [Redis](https://github.com/redis/go-redis) (Embedded via [Miniredis](https://github.com/alicebob/miniredis))
- **TOTP Logic**: [pquerna/otp](https://github.com/pquerna/otp)

## 📁 Project Structure

```text
├── api/
│   └── routes/routes.go        # Route definitions
├── cmd/
│   └── api/main.go             # Application entry point
├── internal/
│   ├── auth/
│   │   └── controller.go       # Auth & MFA logic
│   ├── database/
│   │   ├── db.go               # SQLite initialization
│   │   └── redis.go            # Embedded Redis setup
│   ├── models/
│   │   └── user.go             # GORM user model
│   ├── totp/
│   │   └── service.go          # TOTP generation & verification
│   └── utils/
│       ├── auth_utils.go       # Password hashing (Bcrypt)
│       └── crypto.go           # AES-GCM encryption
├── web/
│   ├── index.html              # Demo dashboard
│   └── qr_viewer.html          # Base64 QR viewer tool
└── go.mod                      # Dependencies
```

## 🚥 Getting Started

### Prerequisites
- Go 1.21 or higher installed.

### Installation
1. Clone or download the project.
2. Install dependencies:
   ```bash
   go mod tidy
   ```
3. Run the application:
   ```bash
   go run cmd/api/main.go
   ```
4. Access the Demo UI at: **`http://localhost:8091/`**

---

## 📡 API Documentation

### 1. Register User
`POST /api/register`
- **Body**: `{ "username": "dan, "password": "password123" }`
- **Purpose**: Creates a new user record in SQLite.

### 2. Setup TOTP (Enrollment)
`POST /api/totp/setup`
- **Body**: `{ "user_id": 1 }`
- **Response**: Returns a `secret` and a `qr_code` (Base64 string).
- **Purpose**: Generates a new secret, encrypts it, and saves it to the user.

### 3. Enable 2FA
`POST /api/totp/verify-setup`
- **Body**: `{ "user_id": 1, "token": "123456" }`
- **Purpose**: Validates the first code from the user's app to officially turn on 2FA for the account.

### 4. Login Phase 1 (Credentials)
`POST /api/login`
- **Body**: `{ "username": "dan", "password": "password123" }`
- **Response**: Returns a `challenge_id` (UUID) stored in Redis.
- **Purpose**: Validates password and initiates the 2FA challenge.

### 5. Login Phase 2 (MFA Token)
`POST /api/totp/verify-login`
- **Body**: `{ "user_id": 1, "token": "123456", "challenge_id": "UUID" }`
- **Purpose**: Verifies the TOTP token and the Redis challenge to complete the login.

---

## 🔐 Security Details

### Replay Protection
When a TOTP token is verified, it is stored in Redis for 60 seconds. Any subsequent attempt to use the same token within that window is rejected. This prevents attackers from intercepting and reusing a code.

### AES-GCM Encryption
TOTP secrets are "sensitive data." We encrypt them using a 32-byte key before saving them to SQLite. If the database file (`totp.db`) is leaked, the secrets remain unreadable without the encryption key.

## 🧪 Testing with Postman
1. Create a user via `/api/register`.
2. Use the **[QR Viewer](http://localhost:8091/viewer)** to see the QR code from the `/api/totp/setup` response.
3. Scan with Google Authenticator and enable 2FA via `/api/totp/verify-setup`.
4. Perform Phase 1 login to get a `challenge_id`.
5. Perform Phase 2 login using the code from your phone and the `challenge_id`.
