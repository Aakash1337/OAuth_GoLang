// Package token provides JWT token generation and validation functionality
package token

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/oauth-golang/models"
)

var (
	ErrInvalidToken     = errors.New("invalid token")
	ErrExpiredToken     = errors.New("token has expired")
	ErrInvalidSignature = errors.New("invalid token signature")
	ErrInvalidClaims    = errors.New("invalid token claims")
)

// Config holds the configuration for token generation
type Config struct {
	SecretKey            []byte
	AccessTokenDuration  time.Duration
	RefreshTokenDuration time.Duration
	AuthCodeDuration     time.Duration
	Issuer               string
}

// DefaultConfig returns a default token configuration
func DefaultConfig(secretKey string) *Config {
	return &Config{
		SecretKey:            []byte(secretKey),
		AccessTokenDuration:  time.Hour,          // 1 hour
		RefreshTokenDuration: time.Hour * 24 * 7, // 7 days
		AuthCodeDuration:     time.Minute * 10,   // 10 minutes
		Issuer:               "oauth-golang",
	}
}

// Claims represents the JWT claims for access tokens
type Claims struct {
	jwt.RegisteredClaims
	ClientID string         `json:"client_id"`
	UserID   string         `json:"user_id,omitempty"`
	Scopes   []models.Scope `json:"scopes"`
}

// Generator handles token generation and validation
type Generator struct {
	config *Config
}

// NewGenerator creates a new token generator with the given configuration
func NewGenerator(config *Config) *Generator {
	return &Generator{config: config}
}

// GenerateAccessToken generates a new JWT access token
func (g *Generator) GenerateAccessToken(clientID, userID string, scopes []models.Scope) (*models.AccessToken, string, error) {
	now := time.Now()
	expiresAt := now.Add(g.config.AccessTokenDuration)

	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    g.config.Issuer,
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			NotBefore: jwt.NewNumericDate(now),
		},
		ClientID: clientID,
		UserID:   userID,
		Scopes:   scopes,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(g.config.SecretKey)
	if err != nil {
		return nil, "", err
	}

	accessToken := &models.AccessToken{
		Token:     tokenString,
		TokenType: models.TokenTypeBearer,
		ClientID:  clientID,
		UserID:    userID,
		Scopes:    scopes,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}

	return accessToken, tokenString, nil
}

// GenerateRefreshToken generates a new opaque refresh token
func (g *Generator) GenerateRefreshToken(clientID, userID string, scopes []models.Scope) (*models.RefreshToken, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	tokenString := base64.URLEncoding.EncodeToString(tokenBytes)

	now := time.Now()
	return &models.RefreshToken{
		Token:     tokenString,
		ClientID:  clientID,
		UserID:    userID,
		Scopes:    scopes,
		ExpiresAt: now.Add(g.config.RefreshTokenDuration),
		Revoked:   false,
		CreatedAt: now,
	}, nil
}

// GenerateAuthorizationCode generates a new authorization code
func (g *Generator) GenerateAuthorizationCode(clientID, userID, redirectURI, state string, scopes []models.Scope) (*models.AuthorizationCode, error) {
	codeBytes := make([]byte, 32)
	if _, err := rand.Read(codeBytes); err != nil {
		return nil, err
	}
	codeString := base64.URLEncoding.EncodeToString(codeBytes)

	now := time.Now()
	return &models.AuthorizationCode{
		Code:        codeString,
		ClientID:    clientID,
		UserID:      userID,
		RedirectURI: redirectURI,
		Scopes:      scopes,
		State:       state,
		ExpiresAt:   now.Add(g.config.AuthCodeDuration),
		Used:        false,
		CreatedAt:   now,
	}, nil
}

// ValidateAccessToken validates a JWT access token and returns its claims
func (g *Generator) ValidateAccessToken(tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidSignature
		}
		return g.config.SecretKey, nil
	})

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrExpiredToken
		}
		return nil, ErrInvalidToken
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, ErrInvalidClaims
	}

	return claims, nil
}

// GenerateRandomString generates a cryptographically secure random string
func GenerateRandomString(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(bytes)[:length], nil
}

// GetAccessTokenDuration returns the configured access token duration in seconds
func (g *Generator) GetAccessTokenDuration() int64 {
	return int64(g.config.AccessTokenDuration.Seconds())
}
