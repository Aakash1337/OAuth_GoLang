package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/oauth-golang/models"
	"github.com/oauth-golang/storage"
	"github.com/oauth-golang/token"
)

func setupTestServer(t *testing.T) (*Server, *storage.MemoryStorage, *models.Client, string) {
	store := storage.NewMemoryStorage()
	config := token.DefaultConfig("test-secret-key")
	generator := token.NewGenerator(config)
	server := NewServer(store, generator)

	// Create test user
	_, err := store.CreateUser("testuser", "test@example.com", "testpass")
	if err != nil {
		t.Fatalf("Failed to create test user: %v", err)
	}

	// Create test client
	client, secret, err := store.CreateClient(
		"Test Client",
		[]string{"http://localhost/callback"},
		[]models.GrantType{
			models.GrantTypeAuthorizationCode,
			models.GrantTypeClientCredentials,
			models.GrantTypePassword,
			models.GrantTypeRefreshToken,
		},
		[]models.Scope{models.ScopeRead, models.ScopeWrite, models.ScopeProfile},
		false,
	)
	if err != nil {
		t.Fatalf("Failed to create test client: %v", err)
	}

	return server, store, client, secret
}

func TestClientCredentialsGrant(t *testing.T) {
	server, _, client, secret := setupTestServer(t)

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("scope", "read write")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d: %s", rr.Code, rr.Body.String())
		return
	}

	var response models.TokenResponse
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Errorf("Failed to decode response: %v", err)
		return
	}

	if response.AccessToken == "" {
		t.Error("Expected access token in response")
	}

	if response.TokenType != models.TokenTypeBearer {
		t.Errorf("Expected token type Bearer, got %s", response.TokenType)
	}
}

func TestPasswordGrant(t *testing.T) {
	server, _, client, secret := setupTestServer(t)

	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("username", "testuser")
	form.Set("password", "testpass")
	form.Set("scope", "read profile")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d: %s", rr.Code, rr.Body.String())
		return
	}

	var response models.TokenResponse
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Errorf("Failed to decode response: %v", err)
		return
	}

	if response.AccessToken == "" {
		t.Error("Expected access token in response")
	}

	if response.RefreshToken == "" {
		t.Error("Expected refresh token in response")
	}
}

func TestInvalidClientCredentials(t *testing.T) {
	server, _, client, _ := setupTestServer(t)

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", client.ID)
	form.Set("client_secret", "wrong-secret")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", rr.Code)
	}
}

func TestInvalidGrantType(t *testing.T) {
	server, _, client, secret := setupTestServer(t)

	form := url.Values{}
	form.Set("grant_type", "invalid_grant")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", rr.Code)
	}

	var response models.ErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Errorf("Failed to decode error response: %v", err)
		return
	}

	if response.Error != models.ErrUnsupportedGrantType {
		t.Errorf("Expected error %s, got %s", models.ErrUnsupportedGrantType, response.Error)
	}
}

func TestRefreshTokenGrant(t *testing.T) {
	server, _, client, secret := setupTestServer(t)

	// First, get a refresh token via password grant
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("username", "testuser")
	form.Set("password", "testpass")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Password grant failed: %s", rr.Body.String())
	}

	var tokenResponse models.TokenResponse
	json.NewDecoder(rr.Body).Decode(&tokenResponse)

	// Now use the refresh token
	form = url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("refresh_token", tokenResponse.RefreshToken)

	req = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr = httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d: %s", rr.Code, rr.Body.String())
		return
	}

	var refreshResponse models.TokenResponse
	json.NewDecoder(rr.Body).Decode(&refreshResponse)

	if refreshResponse.AccessToken == "" {
		t.Error("Expected new access token")
	}

	if refreshResponse.RefreshToken == "" {
		t.Error("Expected new refresh token")
	}

	// Old refresh token should no longer work
	form = url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("refresh_token", tokenResponse.RefreshToken)

	req = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr = httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected old refresh token to fail with 400, got %d", rr.Code)
	}
}

func TestAuthorizationEndpoint(t *testing.T) {
	server, _, client, _ := setupTestServer(t)

	// Test GET request shows authorization form
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+url.Values{
		"response_type": {"code"},
		"client_id":     {client.ID},
		"redirect_uri":  {"http://localhost/callback"},
		"scope":         {"read profile"},
		"state":         {"test-state"},
	}.Encode(), nil)

	rr := httptest.NewRecorder()
	server.HandleAuthorize(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	if !strings.Contains(rr.Body.String(), "Authorization Request") {
		t.Error("Expected authorization form in response")
	}
}

func TestAuthorizationCodeGrant(t *testing.T) {
	server, store, client, secret := setupTestServer(t)

	// Create an authorization code directly
	config := token.DefaultConfig("test-secret-key")
	generator := token.NewGenerator(config)

	user, _ := store.GetUserByUsername("testuser")
	authCode, _ := generator.GenerateAuthorizationCode(
		client.ID,
		user.ID,
		"http://localhost/callback",
		"test-state",
		[]models.Scope{models.ScopeRead, models.ScopeProfile},
	)
	store.SaveAuthorizationCode(authCode)

	// Exchange the code for tokens
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", authCode.Code)
	form.Set("redirect_uri", "http://localhost/callback")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d: %s", rr.Code, rr.Body.String())
		return
	}

	var response models.TokenResponse
	json.NewDecoder(rr.Body).Decode(&response)

	if response.AccessToken == "" {
		t.Error("Expected access token")
	}

	// Code should not work again
	req = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr = httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected code reuse to fail with 400, got %d", rr.Code)
	}
}

func TestTokenRevocation(t *testing.T) {
	server, _, client, secret := setupTestServer(t)

	// Get a refresh token
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("username", "testuser")
	form.Set("password", "testpass")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	var tokenResponse models.TokenResponse
	json.NewDecoder(rr.Body).Decode(&tokenResponse)

	// Revoke the refresh token
	form = url.Values{}
	form.Set("token", tokenResponse.RefreshToken)
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)

	req = httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr = httptest.NewRecorder()
	server.HandleRevoke(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	// Token should no longer work
	form = url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("refresh_token", tokenResponse.RefreshToken)

	req = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr = httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected revoked token to fail with 400, got %d", rr.Code)
	}
}

func TestInvalidRedirectURI(t *testing.T) {
	server, _, client, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+url.Values{
		"response_type": {"code"},
		"client_id":     {client.ID},
		"redirect_uri":  {"http://evil.com/callback"},
		"scope":         {"read"},
		"state":         {"test"},
	}.Encode(), nil)

	rr := httptest.NewRecorder()
	server.HandleAuthorize(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400 for invalid redirect URI, got %d", rr.Code)
	}
}

func TestInvalidScope(t *testing.T) {
	server, _, client, secret := setupTestServer(t)

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", client.ID)
	form.Set("client_secret", secret)
	form.Set("scope", "admin superuser")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	server.HandleToken(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400 for invalid scope, got %d", rr.Code)
	}

	var response models.ErrorResponse
	json.NewDecoder(rr.Body).Decode(&response)

	if response.Error != models.ErrInvalidScope {
		t.Errorf("Expected error %s, got %s", models.ErrInvalidScope, response.Error)
	}
}
