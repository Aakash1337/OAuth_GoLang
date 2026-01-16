// Package storage provides storage interfaces and implementations for OAuth data
package storage

import (
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/oauth-golang/models"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidInput  = errors.New("invalid input")
)

// Storage defines the interface for OAuth data storage
type Storage interface {
	// User operations
	CreateUser(username, email, password string) (*models.User, error)
	GetUserByID(id string) (*models.User, error)
	GetUserByUsername(username string) (*models.User, error)
	ValidateUserCredentials(username, password string) (*models.User, error)

	// Client operations
	CreateClient(name string, redirectURIs []string, grantTypes []models.GrantType, scopes []models.Scope, public bool) (*models.Client, string, error)
	GetClientByID(id string) (*models.Client, error)
	ValidateClientCredentials(clientID, clientSecret string) (*models.Client, error)

	// Authorization code operations
	SaveAuthorizationCode(code *models.AuthorizationCode) error
	GetAuthorizationCode(code string) (*models.AuthorizationCode, error)
	MarkAuthorizationCodeUsed(code string) error

	// Refresh token operations
	SaveRefreshToken(token *models.RefreshToken) error
	GetRefreshToken(token string) (*models.RefreshToken, error)
	RevokeRefreshToken(token string) error
	RevokeAllUserRefreshTokens(userID, clientID string) error
}

// MemoryStorage implements Storage interface with in-memory storage
type MemoryStorage struct {
	mu                 sync.RWMutex
	users              map[string]*models.User
	usersByUsername    map[string]*models.User
	clients            map[string]*models.Client
	authorizationCodes map[string]*models.AuthorizationCode
	refreshTokens      map[string]*models.RefreshToken
}

// NewMemoryStorage creates a new in-memory storage instance
func NewMemoryStorage() *MemoryStorage {
	return &MemoryStorage{
		users:              make(map[string]*models.User),
		usersByUsername:    make(map[string]*models.User),
		clients:            make(map[string]*models.Client),
		authorizationCodes: make(map[string]*models.AuthorizationCode),
		refreshTokens:      make(map[string]*models.RefreshToken),
	}
}

// CreateUser creates a new user with the given credentials
func (s *MemoryStorage) CreateUser(username, email, password string) (*models.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.usersByUsername[username]; exists {
		return nil, ErrAlreadyExists
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	user := &models.User{
		ID:           uuid.New().String(),
		Username:     username,
		Email:        email,
		PasswordHash: string(passwordHash),
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	s.users[user.ID] = user
	s.usersByUsername[username] = user

	return user, nil
}

// GetUserByID retrieves a user by their ID
func (s *MemoryStorage) GetUserByID(id string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, exists := s.users[id]
	if !exists {
		return nil, ErrNotFound
	}
	return user, nil
}

// GetUserByUsername retrieves a user by their username
func (s *MemoryStorage) GetUserByUsername(username string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, exists := s.usersByUsername[username]
	if !exists {
		return nil, ErrNotFound
	}
	return user, nil
}

// ValidateUserCredentials validates username and password, returns the user if valid
func (s *MemoryStorage) ValidateUserCredentials(username, password string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, exists := s.usersByUsername[username]
	if !exists {
		return nil, ErrNotFound
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, ErrNotFound
	}

	return user, nil
}

// CreateClient creates a new OAuth client
func (s *MemoryStorage) CreateClient(name string, redirectURIs []string, grantTypes []models.GrantType, scopes []models.Scope, public bool) (*models.Client, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clientID := uuid.New().String()
	clientSecret := ""
	secretHash := ""

	if !public {
		// Generate a random secret for confidential clients
		secretBytes := make([]byte, 32)
		for i := range secretBytes {
			secretBytes[i] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[int(time.Now().UnixNano())%62]
			time.Sleep(time.Nanosecond)
		}
		clientSecret = string(secretBytes)

		hash, err := bcrypt.GenerateFromPassword([]byte(clientSecret), bcrypt.DefaultCost)
		if err != nil {
			return nil, "", err
		}
		secretHash = string(hash)
	}

	now := time.Now()
	client := &models.Client{
		ID:           clientID,
		Secret:       clientSecret,
		SecretHash:   secretHash,
		Name:         name,
		RedirectURIs: redirectURIs,
		GrantTypes:   grantTypes,
		Scopes:       scopes,
		Public:       public,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	s.clients[clientID] = client

	return client, clientSecret, nil
}

// GetClientByID retrieves a client by their ID
func (s *MemoryStorage) GetClientByID(id string) (*models.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	client, exists := s.clients[id]
	if !exists {
		return nil, ErrNotFound
	}
	return client, nil
}

// ValidateClientCredentials validates client ID and secret, returns the client if valid
func (s *MemoryStorage) ValidateClientCredentials(clientID, clientSecret string) (*models.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	client, exists := s.clients[clientID]
	if !exists {
		return nil, ErrNotFound
	}

	if client.Public {
		// Public clients don't require secret validation
		return client, nil
	}

	if err := bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(clientSecret)); err != nil {
		return nil, ErrNotFound
	}

	return client, nil
}

// SaveAuthorizationCode saves an authorization code
func (s *MemoryStorage) SaveAuthorizationCode(code *models.AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.authorizationCodes[code.Code] = code
	return nil
}

// GetAuthorizationCode retrieves an authorization code
func (s *MemoryStorage) GetAuthorizationCode(code string) (*models.AuthorizationCode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	authCode, exists := s.authorizationCodes[code]
	if !exists {
		return nil, ErrNotFound
	}
	return authCode, nil
}

// MarkAuthorizationCodeUsed marks an authorization code as used
func (s *MemoryStorage) MarkAuthorizationCodeUsed(code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	authCode, exists := s.authorizationCodes[code]
	if !exists {
		return ErrNotFound
	}
	authCode.Used = true
	return nil
}

// SaveRefreshToken saves a refresh token
func (s *MemoryStorage) SaveRefreshToken(token *models.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.refreshTokens[token.Token] = token
	return nil
}

// GetRefreshToken retrieves a refresh token
func (s *MemoryStorage) GetRefreshToken(token string) (*models.RefreshToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	refreshToken, exists := s.refreshTokens[token]
	if !exists {
		return nil, ErrNotFound
	}
	return refreshToken, nil
}

// RevokeRefreshToken revokes a refresh token
func (s *MemoryStorage) RevokeRefreshToken(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	refreshToken, exists := s.refreshTokens[token]
	if !exists {
		return ErrNotFound
	}
	refreshToken.Revoked = true
	return nil
}

// RevokeAllUserRefreshTokens revokes all refresh tokens for a user and client
func (s *MemoryStorage) RevokeAllUserRefreshTokens(userID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, token := range s.refreshTokens {
		if token.UserID == userID && token.ClientID == clientID {
			token.Revoked = true
		}
	}
	return nil
}

// CleanupExpired removes expired authorization codes and refresh tokens
func (s *MemoryStorage) CleanupExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	for code, authCode := range s.authorizationCodes {
		if authCode.ExpiresAt.Before(now) || authCode.Used {
			delete(s.authorizationCodes, code)
		}
	}

	for token, refreshToken := range s.refreshTokens {
		if refreshToken.ExpiresAt.Before(now) || refreshToken.Revoked {
			delete(s.refreshTokens, token)
		}
	}
}
