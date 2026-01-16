// Package middleware provides HTTP middleware for OAuth authentication
package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/oauth-golang/models"
	"github.com/oauth-golang/token"
)

// ContextKey is the type for context keys
type ContextKey string

const (
	// ClaimsContextKey is the context key for storing JWT claims
	ClaimsContextKey ContextKey = "claims"
)

// AuthMiddleware provides OAuth token validation middleware
type AuthMiddleware struct {
	generator *token.Generator
}

// NewAuthMiddleware creates a new authentication middleware
func NewAuthMiddleware(generator *token.Generator) *AuthMiddleware {
	return &AuthMiddleware{generator: generator}
}

// Authenticate validates the Bearer token and adds claims to the request context
func (m *AuthMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, `{"error":"missing_token","error_description":"Authorization header required"}`, http.StatusUnauthorized)
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			http.Error(w, `{"error":"invalid_token","error_description":"Invalid authorization header format"}`, http.StatusUnauthorized)
			return
		}

		tokenString := parts[1]
		claims, err := m.generator.ValidateAccessToken(tokenString)
		if err != nil {
			switch err {
			case token.ErrExpiredToken:
				http.Error(w, `{"error":"invalid_token","error_description":"Token has expired"}`, http.StatusUnauthorized)
			default:
				http.Error(w, `{"error":"invalid_token","error_description":"Invalid token"}`, http.StatusUnauthorized)
			}
			return
		}

		// Add claims to context
		ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireScopes validates that the token has the required scopes
func (m *AuthMiddleware) RequireScopes(scopes ...models.Scope) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetClaims(r.Context())
			if claims == nil {
				http.Error(w, `{"error":"unauthorized","error_description":"No valid token found"}`, http.StatusUnauthorized)
				return
			}

			for _, requiredScope := range scopes {
				if !models.HasScope(claims.Scopes, requiredScope) {
					http.Error(w, `{"error":"insufficient_scope","error_description":"Token does not have required scope"}`, http.StatusForbidden)
					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// GetClaims retrieves the JWT claims from the request context
func GetClaims(ctx context.Context) *token.Claims {
	claims, ok := ctx.Value(ClaimsContextKey).(*token.Claims)
	if !ok {
		return nil
	}
	return claims
}

// GetUserID retrieves the user ID from the request context
func GetUserID(ctx context.Context) string {
	claims := GetClaims(ctx)
	if claims == nil {
		return ""
	}
	return claims.UserID
}

// GetClientID retrieves the client ID from the request context
func GetClientID(ctx context.Context) string {
	claims := GetClaims(ctx)
	if claims == nil {
		return ""
	}
	return claims.ClientID
}

// GetScopes retrieves the scopes from the request context
func GetScopes(ctx context.Context) []models.Scope {
	claims := GetClaims(ctx)
	if claims == nil {
		return nil
	}
	return claims.Scopes
}

// OptionalAuth extracts token claims if present, but doesn't require authentication
func (m *AuthMiddleware) OptionalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			next.ServeHTTP(w, r)
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			next.ServeHTTP(w, r)
			return
		}

		tokenString := parts[1]
		claims, err := m.generator.ValidateAccessToken(tokenString)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}

		ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Chain creates a middleware chain
func Chain(middlewares ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(final http.Handler) http.Handler {
		for i := len(middlewares) - 1; i >= 0; i-- {
			final = middlewares[i](final)
		}
		return final
	}
}
