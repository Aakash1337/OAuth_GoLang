// Package models defines the core data structures for OAuth 2.0 implementation
package models

import (
	"time"
)

// GrantType represents OAuth 2.0 grant types
type GrantType string

const (
	GrantTypeAuthorizationCode GrantType = "authorization_code"
	GrantTypeClientCredentials GrantType = "client_credentials"
	GrantTypeRefreshToken      GrantType = "refresh_token"
	GrantTypePassword          GrantType = "password"
)

// TokenType represents the type of token
type TokenType string

const (
	TokenTypeBearer TokenType = "Bearer"
)

// ResponseType represents OAuth 2.0 response types
type ResponseType string

const (
	ResponseTypeCode  ResponseType = "code"
	ResponseTypeToken ResponseType = "token"
)

// Scope represents OAuth 2.0 scopes
type Scope string

const (
	ScopeRead    Scope = "read"
	ScopeWrite   Scope = "write"
	ScopeProfile Scope = "profile"
	ScopeEmail   Scope = "email"
	ScopeOpenID  Scope = "openid"
)

// User represents a resource owner in the OAuth system
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Client represents an OAuth 2.0 client application
type Client struct {
	ID           string      `json:"client_id"`
	Secret       string      `json:"-"`
	SecretHash   string      `json:"-"`
	Name         string      `json:"name"`
	RedirectURIs []string    `json:"redirect_uris"`
	GrantTypes   []GrantType `json:"grant_types"`
	Scopes       []Scope     `json:"scopes"`
	Public       bool        `json:"public"` // Public clients don't require secret
	CreatedAt    time.Time   `json:"created_at"`
	UpdatedAt    time.Time   `json:"updated_at"`
}

// AuthorizationCode represents an OAuth 2.0 authorization code
type AuthorizationCode struct {
	Code        string    `json:"code"`
	ClientID    string    `json:"client_id"`
	UserID      string    `json:"user_id"`
	RedirectURI string    `json:"redirect_uri"`
	Scopes      []Scope   `json:"scopes"`
	State       string    `json:"state"`
	ExpiresAt   time.Time `json:"expires_at"`
	Used        bool      `json:"used"`
	CreatedAt   time.Time `json:"created_at"`
}

// IsExpired checks if the authorization code has expired
func (ac *AuthorizationCode) IsExpired() bool {
	return time.Now().After(ac.ExpiresAt)
}

// AccessToken represents an OAuth 2.0 access token
type AccessToken struct {
	Token     string    `json:"access_token"`
	TokenType TokenType `json:"token_type"`
	ClientID  string    `json:"client_id"`
	UserID    string    `json:"user_id,omitempty"`
	Scopes    []Scope   `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// IsExpired checks if the access token has expired
func (at *AccessToken) IsExpired() bool {
	return time.Now().After(at.ExpiresAt)
}

// RefreshToken represents an OAuth 2.0 refresh token
type RefreshToken struct {
	Token     string    `json:"refresh_token"`
	ClientID  string    `json:"client_id"`
	UserID    string    `json:"user_id"`
	Scopes    []Scope   `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"created_at"`
}

// IsExpired checks if the refresh token has expired
func (rt *RefreshToken) IsExpired() bool {
	return time.Now().After(rt.ExpiresAt)
}

// TokenResponse represents the OAuth 2.0 token endpoint response
type TokenResponse struct {
	AccessToken  string    `json:"access_token"`
	TokenType    TokenType `json:"token_type"`
	ExpiresIn    int64     `json:"expires_in"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Scope        string    `json:"scope,omitempty"`
}

// TokenRequest represents a token endpoint request
type TokenRequest struct {
	GrantType    GrantType `json:"grant_type"`
	Code         string    `json:"code,omitempty"`
	RedirectURI  string    `json:"redirect_uri,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
	ClientSecret string    `json:"client_secret,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Username     string    `json:"username,omitempty"`
	Password     string    `json:"password,omitempty"`
	Scope        string    `json:"scope,omitempty"`
}

// AuthorizationRequest represents an authorization endpoint request
type AuthorizationRequest struct {
	ResponseType ResponseType `json:"response_type"`
	ClientID     string       `json:"client_id"`
	RedirectURI  string       `json:"redirect_uri"`
	Scope        string       `json:"scope"`
	State        string       `json:"state"`
}

// ErrorResponse represents an OAuth 2.0 error response
type ErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

// OAuth 2.0 Error codes
const (
	ErrInvalidRequest          = "invalid_request"
	ErrUnauthorizedClient      = "unauthorized_client"
	ErrAccessDenied            = "access_denied"
	ErrUnsupportedResponseType = "unsupported_response_type"
	ErrInvalidScope            = "invalid_scope"
	ErrServerError             = "server_error"
	ErrTemporarilyUnavailable  = "temporarily_unavailable"
	ErrInvalidClient           = "invalid_client"
	ErrInvalidGrant            = "invalid_grant"
	ErrUnsupportedGrantType    = "unsupported_grant_type"
)

// HasScope checks if the given scope is present in the scopes slice
func HasScope(scopes []Scope, target Scope) bool {
	for _, s := range scopes {
		if s == target {
			return true
		}
	}
	return false
}

// ScopesToString converts a slice of scopes to a space-separated string
func ScopesToString(scopes []Scope) string {
	result := ""
	for i, s := range scopes {
		if i > 0 {
			result += " "
		}
		result += string(s)
	}
	return result
}

// ParseScopes parses a space-separated scope string into a slice of Scope
func ParseScopes(scopeStr string) []Scope {
	if scopeStr == "" {
		return []Scope{}
	}
	var scopes []Scope
	current := ""
	for _, c := range scopeStr {
		if c == ' ' {
			if current != "" {
				scopes = append(scopes, Scope(current))
				current = ""
			}
		} else {
			current += string(c)
		}
	}
	if current != "" {
		scopes = append(scopes, Scope(current))
	}
	return scopes
}
