package token

import (
	"testing"
	"time"

	"github.com/oauth-golang/models"
)

func TestGenerateAccessToken(t *testing.T) {
	config := DefaultConfig("test-secret-key")
	generator := NewGenerator(config)

	scopes := []models.Scope{models.ScopeRead, models.ScopeProfile}
	accessToken, tokenString, err := generator.GenerateAccessToken("client-123", "user-456", scopes)

	if err != nil {
		t.Fatalf("Failed to generate access token: %v", err)
	}

	if accessToken == nil {
		t.Fatal("Access token is nil")
	}

	if tokenString == "" {
		t.Error("Token string is empty")
	}

	if accessToken.ClientID != "client-123" {
		t.Errorf("Expected client ID 'client-123', got '%s'", accessToken.ClientID)
	}

	if accessToken.UserID != "user-456" {
		t.Errorf("Expected user ID 'user-456', got '%s'", accessToken.UserID)
	}

	if accessToken.TokenType != models.TokenTypeBearer {
		t.Errorf("Expected token type Bearer, got '%s'", accessToken.TokenType)
	}

	if len(accessToken.Scopes) != 2 {
		t.Errorf("Expected 2 scopes, got %d", len(accessToken.Scopes))
	}
}

func TestValidateAccessToken(t *testing.T) {
	config := DefaultConfig("test-secret-key")
	generator := NewGenerator(config)

	scopes := []models.Scope{models.ScopeRead, models.ScopeWrite}
	_, tokenString, _ := generator.GenerateAccessToken("client-123", "user-456", scopes)

	claims, err := generator.ValidateAccessToken(tokenString)
	if err != nil {
		t.Fatalf("Failed to validate token: %v", err)
	}

	if claims.ClientID != "client-123" {
		t.Errorf("Expected client ID 'client-123', got '%s'", claims.ClientID)
	}

	if claims.UserID != "user-456" {
		t.Errorf("Expected user ID 'user-456', got '%s'", claims.UserID)
	}

	if len(claims.Scopes) != 2 {
		t.Errorf("Expected 2 scopes, got %d", len(claims.Scopes))
	}
}

func TestValidateInvalidToken(t *testing.T) {
	config := DefaultConfig("test-secret-key")
	generator := NewGenerator(config)

	_, err := generator.ValidateAccessToken("invalid-token")
	if err == nil {
		t.Error("Expected error for invalid token")
	}

	if err != ErrInvalidToken {
		t.Errorf("Expected ErrInvalidToken, got %v", err)
	}
}

func TestValidateTokenWithWrongKey(t *testing.T) {
	config1 := DefaultConfig("secret-key-1")
	generator1 := NewGenerator(config1)

	config2 := DefaultConfig("secret-key-2")
	generator2 := NewGenerator(config2)

	_, tokenString, _ := generator1.GenerateAccessToken("client", "user", nil)

	_, err := generator2.ValidateAccessToken(tokenString)
	if err == nil {
		t.Error("Expected error when validating token with wrong key")
	}
}

func TestExpiredToken(t *testing.T) {
	config := &Config{
		SecretKey:            []byte("test-secret"),
		AccessTokenDuration:  -time.Hour, // Already expired
		RefreshTokenDuration: time.Hour,
		AuthCodeDuration:     time.Minute,
		Issuer:               "test",
	}
	generator := NewGenerator(config)

	_, tokenString, _ := generator.GenerateAccessToken("client", "user", nil)

	_, err := generator.ValidateAccessToken(tokenString)
	if err != ErrExpiredToken {
		t.Errorf("Expected ErrExpiredToken, got %v", err)
	}
}

func TestGenerateRefreshToken(t *testing.T) {
	config := DefaultConfig("test-secret")
	generator := NewGenerator(config)

	scopes := []models.Scope{models.ScopeRead}
	refreshToken, err := generator.GenerateRefreshToken("client-123", "user-456", scopes)

	if err != nil {
		t.Fatalf("Failed to generate refresh token: %v", err)
	}

	if refreshToken.Token == "" {
		t.Error("Refresh token is empty")
	}

	if refreshToken.ClientID != "client-123" {
		t.Errorf("Expected client ID 'client-123', got '%s'", refreshToken.ClientID)
	}

	if refreshToken.UserID != "user-456" {
		t.Errorf("Expected user ID 'user-456', got '%s'", refreshToken.UserID)
	}

	if refreshToken.Revoked {
		t.Error("New refresh token should not be revoked")
	}
}

func TestGenerateAuthorizationCode(t *testing.T) {
	config := DefaultConfig("test-secret")
	generator := NewGenerator(config)

	scopes := []models.Scope{models.ScopeRead, models.ScopeProfile}
	authCode, err := generator.GenerateAuthorizationCode(
		"client-123",
		"user-456",
		"http://localhost/callback",
		"state-xyz",
		scopes,
	)

	if err != nil {
		t.Fatalf("Failed to generate authorization code: %v", err)
	}

	if authCode.Code == "" {
		t.Error("Authorization code is empty")
	}

	if authCode.ClientID != "client-123" {
		t.Errorf("Expected client ID 'client-123', got '%s'", authCode.ClientID)
	}

	if authCode.UserID != "user-456" {
		t.Errorf("Expected user ID 'user-456', got '%s'", authCode.UserID)
	}

	if authCode.RedirectURI != "http://localhost/callback" {
		t.Errorf("Expected redirect URI 'http://localhost/callback', got '%s'", authCode.RedirectURI)
	}

	if authCode.State != "state-xyz" {
		t.Errorf("Expected state 'state-xyz', got '%s'", authCode.State)
	}

	if authCode.Used {
		t.Error("New authorization code should not be used")
	}
}

func TestAuthorizationCodeExpiry(t *testing.T) {
	code := &models.AuthorizationCode{
		ExpiresAt: time.Now().Add(-time.Hour),
	}

	if !code.IsExpired() {
		t.Error("Code should be expired")
	}

	code.ExpiresAt = time.Now().Add(time.Hour)
	if code.IsExpired() {
		t.Error("Code should not be expired")
	}
}

func TestRefreshTokenExpiry(t *testing.T) {
	token := &models.RefreshToken{
		ExpiresAt: time.Now().Add(-time.Hour),
	}

	if !token.IsExpired() {
		t.Error("Token should be expired")
	}

	token.ExpiresAt = time.Now().Add(time.Hour)
	if token.IsExpired() {
		t.Error("Token should not be expired")
	}
}

func TestAccessTokenExpiry(t *testing.T) {
	token := &models.AccessToken{
		ExpiresAt: time.Now().Add(-time.Hour),
	}

	if !token.IsExpired() {
		t.Error("Token should be expired")
	}

	token.ExpiresAt = time.Now().Add(time.Hour)
	if token.IsExpired() {
		t.Error("Token should not be expired")
	}
}

func TestGenerateRandomString(t *testing.T) {
	s1, err := GenerateRandomString(32)
	if err != nil {
		t.Fatalf("Failed to generate random string: %v", err)
	}

	s2, err := GenerateRandomString(32)
	if err != nil {
		t.Fatalf("Failed to generate random string: %v", err)
	}

	if len(s1) != 32 {
		t.Errorf("Expected length 32, got %d", len(s1))
	}

	if s1 == s2 {
		t.Error("Two random strings should not be equal")
	}
}
