// Package oauth provides the OAuth 2.0 authorization server implementation
package oauth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/oauth-golang/models"
	"github.com/oauth-golang/storage"
	"github.com/oauth-golang/token"
)

// Server represents the OAuth 2.0 authorization server
type Server struct {
	storage   storage.Storage
	generator *token.Generator
}

// NewServer creates a new OAuth server instance
func NewServer(storage storage.Storage, generator *token.Generator) *Server {
	return &Server{
		storage:   storage,
		generator: generator,
	}
}

// writeJSON writes a JSON response
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// writeError writes an OAuth error response
func writeError(w http.ResponseWriter, status int, errorCode, errorDescription string) {
	writeJSON(w, status, models.ErrorResponse{
		Error:            errorCode,
		ErrorDescription: errorDescription,
	})
}

// HandleAuthorize handles the authorization endpoint (GET /oauth/authorize)
func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, models.ErrInvalidRequest, "method not allowed")
		return
	}

	// Parse request parameters
	var (
		responseType = r.URL.Query().Get("response_type")
		clientID     = r.URL.Query().Get("client_id")
		redirectURI  = r.URL.Query().Get("redirect_uri")
		scope        = r.URL.Query().Get("scope")
		state        = r.URL.Query().Get("state")
	)

	// Validate client
	client, err := s.storage.GetClientByID(clientID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "client not found")
		return
	}

	// Validate redirect URI
	if !s.validateRedirectURI(client, redirectURI) {
		writeError(w, http.StatusBadRequest, models.ErrInvalidRequest, "invalid redirect_uri")
		return
	}

	// Validate response type
	if responseType != string(models.ResponseTypeCode) && responseType != string(models.ResponseTypeToken) {
		s.redirectWithError(w, r, redirectURI, models.ErrUnsupportedResponseType, "unsupported response_type", state)
		return
	}

	// Validate scopes
	requestedScopes := models.ParseScopes(scope)
	if !s.validateScopes(client, requestedScopes) {
		s.redirectWithError(w, r, redirectURI, models.ErrInvalidScope, "invalid scope", state)
		return
	}

	// For this example, we'll render a simple login/consent form
	// In production, you'd integrate with your authentication system
	if r.Method == http.MethodGet {
		s.renderAuthorizationForm(w, r, client, redirectURI, scope, state, responseType)
		return
	}

	// Handle POST (form submission)
	if err := r.ParseForm(); err != nil {
		s.redirectWithError(w, r, redirectURI, models.ErrInvalidRequest, "invalid form data", state)
		return
	}

	// Get user credentials from form
	username := r.FormValue("username")
	password := r.FormValue("password")
	action := r.FormValue("action")

	// Check if user denied
	if action == "deny" {
		s.redirectWithError(w, r, redirectURI, models.ErrAccessDenied, "user denied access", state)
		return
	}

	// Validate user credentials
	user, err := s.storage.ValidateUserCredentials(username, password)
	if err != nil {
		s.renderAuthorizationFormWithError(w, r, client, redirectURI, scope, state, responseType, "Invalid credentials")
		return
	}

	// Handle authorization code flow
	if responseType == string(models.ResponseTypeCode) {
		authCode, err := s.generator.GenerateAuthorizationCode(clientID, user.ID, redirectURI, state, requestedScopes)
		if err != nil {
			s.redirectWithError(w, r, redirectURI, models.ErrServerError, "failed to generate authorization code", state)
			return
		}

		if err := s.storage.SaveAuthorizationCode(authCode); err != nil {
			s.redirectWithError(w, r, redirectURI, models.ErrServerError, "failed to save authorization code", state)
			return
		}

		// Redirect with authorization code
		redirectURL, _ := url.Parse(redirectURI)
		q := redirectURL.Query()
		q.Set("code", authCode.Code)
		if state != "" {
			q.Set("state", state)
		}
		redirectURL.RawQuery = q.Encode()

		http.Redirect(w, r, redirectURL.String(), http.StatusFound)
		return
	}

	// Handle implicit flow (response_type=token)
	if responseType == string(models.ResponseTypeToken) {
		accessToken, tokenString, err := s.generator.GenerateAccessToken(clientID, user.ID, requestedScopes)
		if err != nil {
			s.redirectWithError(w, r, redirectURI, models.ErrServerError, "failed to generate access token", state)
			return
		}

		// Redirect with access token in fragment
		redirectURL, _ := url.Parse(redirectURI)
		fragment := url.Values{}
		fragment.Set("access_token", tokenString)
		fragment.Set("token_type", string(accessToken.TokenType))
		fragment.Set("expires_in", string(rune(s.generator.GetAccessTokenDuration())))
		if state != "" {
			fragment.Set("state", state)
		}
		if scope != "" {
			fragment.Set("scope", scope)
		}
		redirectURL.Fragment = fragment.Encode()

		http.Redirect(w, r, redirectURL.String(), http.StatusFound)
		return
	}
}

// HandleToken handles the token endpoint (POST /oauth/token)
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, models.ErrInvalidRequest, "method not allowed")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, models.ErrInvalidRequest, "invalid form data")
		return
	}

	grantType := models.GrantType(r.FormValue("grant_type"))

	switch grantType {
	case models.GrantTypeAuthorizationCode:
		s.handleAuthorizationCodeGrant(w, r)
	case models.GrantTypeClientCredentials:
		s.handleClientCredentialsGrant(w, r)
	case models.GrantTypeRefreshToken:
		s.handleRefreshTokenGrant(w, r)
	case models.GrantTypePassword:
		s.handlePasswordGrant(w, r)
	default:
		writeError(w, http.StatusBadRequest, models.ErrUnsupportedGrantType, "unsupported grant_type")
	}
}

// handleAuthorizationCodeGrant handles the authorization code grant type
func (s *Server) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	clientID, clientSecret, ok := s.getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "client credentials required")
		return
	}

	// Validate client
	client, err := s.storage.ValidateClientCredentials(clientID, clientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "invalid client credentials")
		return
	}

	// Validate grant type is allowed for this client
	if !s.clientHasGrantType(client, models.GrantTypeAuthorizationCode) {
		writeError(w, http.StatusUnauthorized, models.ErrUnauthorizedClient, "client not authorized for this grant type")
		return
	}

	// Get and validate authorization code
	authCode, err := s.storage.GetAuthorizationCode(code)
	if err != nil {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "invalid authorization code")
		return
	}

	if authCode.Used {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "authorization code already used")
		return
	}

	if authCode.IsExpired() {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "authorization code expired")
		return
	}

	if authCode.ClientID != clientID {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "authorization code was issued to another client")
		return
	}

	if authCode.RedirectURI != redirectURI {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "redirect_uri mismatch")
		return
	}

	// Mark code as used
	if err := s.storage.MarkAuthorizationCodeUsed(code); err != nil {
		writeError(w, http.StatusInternalServerError, models.ErrServerError, "failed to mark code as used")
		return
	}

	// Generate tokens
	s.issueTokens(w, clientID, authCode.UserID, authCode.Scopes)
}

// handleClientCredentialsGrant handles the client credentials grant type
func (s *Server) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, ok := s.getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "client credentials required")
		return
	}

	// Validate client
	client, err := s.storage.ValidateClientCredentials(clientID, clientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "invalid client credentials")
		return
	}

	// Validate grant type is allowed for this client
	if !s.clientHasGrantType(client, models.GrantTypeClientCredentials) {
		writeError(w, http.StatusUnauthorized, models.ErrUnauthorizedClient, "client not authorized for this grant type")
		return
	}

	// Parse requested scopes
	scope := r.FormValue("scope")
	requestedScopes := models.ParseScopes(scope)
	if len(requestedScopes) == 0 {
		requestedScopes = client.Scopes
	}

	if !s.validateScopes(client, requestedScopes) {
		writeError(w, http.StatusBadRequest, models.ErrInvalidScope, "invalid scope")
		return
	}

	// Generate access token (no refresh token for client credentials)
	accessToken, tokenString, err := s.generator.GenerateAccessToken(clientID, "", requestedScopes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, models.ErrServerError, "failed to generate access token")
		return
	}

	writeJSON(w, http.StatusOK, models.TokenResponse{
		AccessToken: tokenString,
		TokenType:   accessToken.TokenType,
		ExpiresIn:   s.generator.GetAccessTokenDuration(),
		Scope:       models.ScopesToString(requestedScopes),
	})
}

// handleRefreshTokenGrant handles the refresh token grant type
func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	refreshTokenStr := r.FormValue("refresh_token")
	clientID, clientSecret, ok := s.getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "client credentials required")
		return
	}

	// Validate client
	client, err := s.storage.ValidateClientCredentials(clientID, clientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "invalid client credentials")
		return
	}

	// Validate grant type is allowed for this client
	if !s.clientHasGrantType(client, models.GrantTypeRefreshToken) {
		writeError(w, http.StatusUnauthorized, models.ErrUnauthorizedClient, "client not authorized for this grant type")
		return
	}

	// Get and validate refresh token
	refreshToken, err := s.storage.GetRefreshToken(refreshTokenStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "invalid refresh token")
		return
	}

	if refreshToken.Revoked {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "refresh token has been revoked")
		return
	}

	if refreshToken.IsExpired() {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "refresh token expired")
		return
	}

	if refreshToken.ClientID != clientID {
		writeError(w, http.StatusBadRequest, models.ErrInvalidGrant, "refresh token was issued to another client")
		return
	}

	// Revoke old refresh token
	if err := s.storage.RevokeRefreshToken(refreshTokenStr); err != nil {
		writeError(w, http.StatusInternalServerError, models.ErrServerError, "failed to revoke old refresh token")
		return
	}

	// Issue new tokens
	s.issueTokens(w, clientID, refreshToken.UserID, refreshToken.Scopes)
}

// handlePasswordGrant handles the resource owner password credentials grant type
func (s *Server) handlePasswordGrant(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")
	clientID, clientSecret, ok := s.getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "client credentials required")
		return
	}

	// Validate client
	client, err := s.storage.ValidateClientCredentials(clientID, clientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "invalid client credentials")
		return
	}

	// Validate grant type is allowed for this client
	if !s.clientHasGrantType(client, models.GrantTypePassword) {
		writeError(w, http.StatusUnauthorized, models.ErrUnauthorizedClient, "client not authorized for this grant type")
		return
	}

	// Validate user credentials
	user, err := s.storage.ValidateUserCredentials(username, password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidGrant, "invalid user credentials")
		return
	}

	// Parse requested scopes
	scope := r.FormValue("scope")
	requestedScopes := models.ParseScopes(scope)
	if len(requestedScopes) == 0 {
		requestedScopes = client.Scopes
	}

	if !s.validateScopes(client, requestedScopes) {
		writeError(w, http.StatusBadRequest, models.ErrInvalidScope, "invalid scope")
		return
	}

	// Issue tokens
	s.issueTokens(w, clientID, user.ID, requestedScopes)
}

// HandleRevoke handles the token revocation endpoint (POST /oauth/revoke)
func (s *Server) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, models.ErrInvalidRequest, "method not allowed")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, models.ErrInvalidRequest, "invalid form data")
		return
	}

	tokenStr := r.FormValue("token")
	tokenTypeHint := r.FormValue("token_type_hint")

	clientID, clientSecret, ok := s.getClientCredentials(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "client credentials required")
		return
	}

	// Validate client
	_, err := s.storage.ValidateClientCredentials(clientID, clientSecret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, models.ErrInvalidClient, "invalid client credentials")
		return
	}

	// Try to revoke as refresh token first (or based on hint)
	if tokenTypeHint == "" || tokenTypeHint == "refresh_token" {
		refreshToken, err := s.storage.GetRefreshToken(tokenStr)
		if err == nil && refreshToken.ClientID == clientID {
			s.storage.RevokeRefreshToken(tokenStr)
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	// Access tokens are stateless JWTs, so we can't really revoke them
	// In production, you'd implement a token blacklist
	w.WriteHeader(http.StatusOK)
}

// issueTokens generates and returns access and refresh tokens
func (s *Server) issueTokens(w http.ResponseWriter, clientID, userID string, scopes []models.Scope) {
	// Generate access token
	accessToken, tokenString, err := s.generator.GenerateAccessToken(clientID, userID, scopes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, models.ErrServerError, "failed to generate access token")
		return
	}

	// Generate refresh token
	refreshToken, err := s.generator.GenerateRefreshToken(clientID, userID, scopes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, models.ErrServerError, "failed to generate refresh token")
		return
	}

	if err := s.storage.SaveRefreshToken(refreshToken); err != nil {
		writeError(w, http.StatusInternalServerError, models.ErrServerError, "failed to save refresh token")
		return
	}

	writeJSON(w, http.StatusOK, models.TokenResponse{
		AccessToken:  tokenString,
		TokenType:    accessToken.TokenType,
		ExpiresIn:    s.generator.GetAccessTokenDuration(),
		RefreshToken: refreshToken.Token,
		Scope:        models.ScopesToString(scopes),
	})
}

// getClientCredentials extracts client credentials from the request
func (s *Server) getClientCredentials(r *http.Request) (clientID, clientSecret string, ok bool) {
	// Try Basic Auth first
	clientID, clientSecret, ok = r.BasicAuth()
	if ok && clientID != "" {
		return clientID, clientSecret, true
	}

	// Fall back to form parameters
	clientID = r.FormValue("client_id")
	clientSecret = r.FormValue("client_secret")

	return clientID, clientSecret, clientID != ""
}

// validateRedirectURI checks if the redirect URI is valid for the client
func (s *Server) validateRedirectURI(client *models.Client, redirectURI string) bool {
	if redirectURI == "" {
		return false
	}
	for _, uri := range client.RedirectURIs {
		if uri == redirectURI {
			return true
		}
	}
	return false
}

// validateScopes checks if all requested scopes are valid for the client
func (s *Server) validateScopes(client *models.Client, requestedScopes []models.Scope) bool {
	for _, requested := range requestedScopes {
		found := false
		for _, allowed := range client.Scopes {
			if requested == allowed {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// clientHasGrantType checks if the client is allowed to use the given grant type
func (s *Server) clientHasGrantType(client *models.Client, grantType models.GrantType) bool {
	for _, gt := range client.GrantTypes {
		if gt == grantType {
			return true
		}
	}
	return false
}

// redirectWithError redirects to the client with an error
func (s *Server) redirectWithError(w http.ResponseWriter, r *http.Request, redirectURI, errorCode, errorDescription, state string) {
	redirectURL, _ := url.Parse(redirectURI)
	q := redirectURL.Query()
	q.Set("error", errorCode)
	q.Set("error_description", errorDescription)
	if state != "" {
		q.Set("state", state)
	}
	redirectURL.RawQuery = q.Encode()

	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

// renderAuthorizationForm renders the login/consent form
func (s *Server) renderAuthorizationForm(w http.ResponseWriter, r *http.Request, client *models.Client, redirectURI, scope, state, responseType string) {
	s.renderAuthorizationFormWithError(w, r, client, redirectURI, scope, state, responseType, "")
}

// renderAuthorizationFormWithError renders the login/consent form with an error message
func (s *Server) renderAuthorizationFormWithError(w http.ResponseWriter, r *http.Request, client *models.Client, redirectURI, scope, state, responseType, errorMsg string) {
	w.Header().Set("Content-Type", "text/html")

	errorHTML := ""
	if errorMsg != "" {
		errorHTML = `<div style="color: red; margin-bottom: 15px;">` + errorMsg + `</div>`
	}

	scopes := models.ParseScopes(scope)
	scopeList := ""
	for _, s := range scopes {
		scopeList += `<li>` + string(s) + `</li>`
	}

	html := `<!DOCTYPE html>
<html>
<head>
    <title>Authorization</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }
        .container { border: 1px solid #ddd; padding: 30px; border-radius: 8px; }
        h2 { margin-top: 0; }
        input[type="text"], input[type="password"] { width: 100%; padding: 10px; margin: 5px 0 15px 0; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; }
        button { padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; margin-right: 10px; }
        .btn-allow { background-color: #4CAF50; color: white; }
        .btn-deny { background-color: #f44336; color: white; }
        ul { padding-left: 20px; }
        .client-name { font-weight: bold; color: #333; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Authorization Request</h2>
        <p><span class="client-name">` + client.Name + `</span> is requesting access to your account.</p>

        <p><strong>Requested permissions:</strong></p>
        <ul>` + scopeList + `</ul>

        ` + errorHTML + `

        <form method="POST">
            <input type="hidden" name="response_type" value="` + responseType + `">
            <input type="hidden" name="client_id" value="` + client.ID + `">
            <input type="hidden" name="redirect_uri" value="` + redirectURI + `">
            <input type="hidden" name="scope" value="` + scope + `">
            <input type="hidden" name="state" value="` + state + `">

            <label>Username:</label>
            <input type="text" name="username" required>

            <label>Password:</label>
            <input type="password" name="password" required>

            <div style="margin-top: 20px;">
                <button type="submit" name="action" value="allow" class="btn-allow">Allow</button>
                <button type="submit" name="action" value="deny" class="btn-deny">Deny</button>
            </div>
        </form>
    </div>
</body>
</html>`

	w.Write([]byte(html))
}

// HandleUserInfo handles the userinfo endpoint (GET /oauth/userinfo)
func (s *Server) HandleUserInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, models.ErrInvalidRequest, "method not allowed")
		return
	}

	// Extract token from Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, models.ErrInvalidRequest, "missing authorization header")
		return
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		w.Header().Set("WWW-Authenticate", "Bearer error=\"invalid_token\"")
		writeError(w, http.StatusUnauthorized, models.ErrInvalidRequest, "invalid authorization header")
		return
	}

	tokenString := parts[1]

	// Validate token
	claims, err := s.generator.ValidateAccessToken(tokenString)
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Bearer error=\"invalid_token\"")
		writeError(w, http.StatusUnauthorized, models.ErrInvalidGrant, "invalid or expired token")
		return
	}

	// Get user info
	user, err := s.storage.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, models.ErrInvalidRequest, "user not found")
		return
	}

	// Build response based on scopes
	response := map[string]interface{}{
		"sub": user.ID,
	}

	if models.HasScope(claims.Scopes, models.ScopeProfile) {
		response["name"] = user.Username
	}

	if models.HasScope(claims.Scopes, models.ScopeEmail) {
		response["email"] = user.Email
	}

	writeJSON(w, http.StatusOK, response)
}
