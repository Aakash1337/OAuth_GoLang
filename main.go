// OAuth 2.0 Server Implementation in Go
//
// This is a complete OAuth 2.0 authorization server implementation that supports:
// - Authorization Code Grant
// - Client Credentials Grant
// - Resource Owner Password Credentials Grant
// - Refresh Token Grant
// - Token Revocation
// - UserInfo Endpoint
//
// Run the server with: go run main.go
// The server will start on http://localhost:8080

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/oauth-golang/middleware"
	"github.com/oauth-golang/models"
	"github.com/oauth-golang/oauth"
	"github.com/oauth-golang/storage"
	"github.com/oauth-golang/token"
)

func main() {
	// Initialize storage
	store := storage.NewMemoryStorage()

	// Get secret key from environment or use default for development
	secretKey := os.Getenv("OAUTH_SECRET_KEY")
	if secretKey == "" {
		secretKey = "your-super-secret-key-change-in-production"
		log.Println("WARNING: Using default secret key. Set OAUTH_SECRET_KEY environment variable in production.")
	}

	// Initialize token generator
	tokenConfig := token.DefaultConfig(secretKey)
	tokenGenerator := token.NewGenerator(tokenConfig)

	// Initialize OAuth server
	oauthServer := oauth.NewServer(store, tokenGenerator)

	// Initialize auth middleware
	authMiddleware := middleware.NewAuthMiddleware(tokenGenerator)

	// Create demo user and client
	setupDemoData(store)

	// Set up HTTP routes
	mux := http.NewServeMux()

	// OAuth endpoints
	mux.HandleFunc("/oauth/authorize", oauthServer.HandleAuthorize)
	mux.HandleFunc("/oauth/token", oauthServer.HandleToken)
	mux.HandleFunc("/oauth/revoke", oauthServer.HandleRevoke)
	mux.HandleFunc("/oauth/userinfo", oauthServer.HandleUserInfo)

	// Public endpoint
	mux.HandleFunc("/api/public", handlePublic)

	// Protected endpoints
	mux.Handle("/api/protected", authMiddleware.Authenticate(http.HandlerFunc(handleProtected)))
	mux.Handle("/api/profile", middleware.Chain(
		authMiddleware.Authenticate,
		authMiddleware.RequireScopes(models.ScopeProfile),
	)(http.HandlerFunc(handleProfile)))

	// Admin endpoints - registration
	mux.HandleFunc("/admin/clients", handleCreateClient(store))
	mux.HandleFunc("/admin/users", handleCreateUser(store))

	// Health check
	mux.HandleFunc("/health", handleHealth)

	// Home page with documentation
	mux.HandleFunc("/", handleHome)

	// CORS middleware wrapper
	handler := corsMiddleware(mux)

	// Start server
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("OAuth 2.0 Server starting on http://localhost:%s", port)
	log.Printf("Demo credentials - Username: demo, Password: demo123")
	if err := http.ListenAndServe(":"+port, handler); err != nil {
		log.Fatal(err)
	}
}

// setupDemoData creates demo user and client for testing
func setupDemoData(store *storage.MemoryStorage) {
	// Create demo user
	user, err := store.CreateUser("demo", "demo@example.com", "demo123")
	if err != nil {
		log.Printf("Failed to create demo user: %v", err)
	} else {
		log.Printf("Demo user created - ID: %s, Username: demo", user.ID)
	}

	// Create demo client
	client, secret, err := store.CreateClient(
		"Demo Application",
		[]string{"http://localhost:3000/callback", "http://localhost:8080/callback"},
		[]models.GrantType{
			models.GrantTypeAuthorizationCode,
			models.GrantTypeClientCredentials,
			models.GrantTypeRefreshToken,
			models.GrantTypePassword,
		},
		[]models.Scope{
			models.ScopeRead,
			models.ScopeWrite,
			models.ScopeProfile,
			models.ScopeEmail,
			models.ScopeOpenID,
		},
		false,
	)
	if err != nil {
		log.Printf("Failed to create demo client: %v", err)
	} else {
		log.Printf("Demo client created - ID: %s, Secret: %s", client.ID, secret)
	}
}

// corsMiddleware adds CORS headers
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// handlePublic is a public endpoint that doesn't require authentication
func handlePublic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": "This is a public endpoint",
	})
}

// handleProtected is a protected endpoint that requires authentication
func handleProtected(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	clientID := middleware.GetClientID(r.Context())
	scopes := middleware.GetScopes(r.Context())

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":   "This is a protected endpoint",
		"user_id":   userID,
		"client_id": clientID,
		"scopes":    scopes,
	})
}

// handleProfile is a protected endpoint that requires the 'profile' scope
func handleProfile(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message": "This endpoint requires the profile scope",
		"user_id": userID,
	})
}

// handleHealth is a health check endpoint
func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status": "healthy",
	})
}

// handleCreateClient handles client registration
func handleCreateClient(store *storage.MemoryStorage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			Name         string   `json:"name"`
			RedirectURIs []string `json:"redirect_uris"`
			GrantTypes   []string `json:"grant_types"`
			Scopes       []string `json:"scopes"`
			Public       bool     `json:"public"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		grantTypes := make([]models.GrantType, len(req.GrantTypes))
		for i, gt := range req.GrantTypes {
			grantTypes[i] = models.GrantType(gt)
		}

		scopes := make([]models.Scope, len(req.Scopes))
		for i, s := range req.Scopes {
			scopes[i] = models.Scope(s)
		}

		client, secret, err := store.CreateClient(req.Name, req.RedirectURIs, grantTypes, scopes, req.Public)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"client_id":     client.ID,
			"client_secret": secret,
			"name":          client.Name,
			"redirect_uris": client.RedirectURIs,
			"grant_types":   client.GrantTypes,
			"scopes":        client.Scopes,
			"public":        client.Public,
		})
	}
}

// handleCreateUser handles user registration
func handleCreateUser(store *storage.MemoryStorage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		user, err := store.CreateUser(req.Username, req.Email, req.Password)
		if err != nil {
			if err == storage.ErrAlreadyExists {
				http.Error(w, "User already exists", http.StatusConflict)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		})
	}
}

// handleHome displays the API documentation
func handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(`<!DOCTYPE html>
<html>
<head>
    <title>OAuth 2.0 Server</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; }
        h1 { color: #333; }
        h2 { color: #666; margin-top: 30px; }
        code { background-color: #f4f4f4; padding: 2px 6px; border-radius: 3px; }
        pre { background-color: #f4f4f4; padding: 15px; border-radius: 5px; overflow-x: auto; }
        .endpoint { margin: 10px 0; }
        .method { font-weight: bold; color: #fff; padding: 2px 8px; border-radius: 3px; margin-right: 10px; }
        .get { background-color: #61affe; }
        .post { background-color: #49cc90; }
    </style>
</head>
<body>
    <h1>OAuth 2.0 Authorization Server</h1>
    <p>A complete OAuth 2.0 implementation in Go, supporting multiple grant types.</p>

    <h2>OAuth Endpoints</h2>
    <div class="endpoint">
        <span class="method get">GET</span>
        <code>/oauth/authorize</code> - Authorization endpoint
    </div>
    <div class="endpoint">
        <span class="method post">POST</span>
        <code>/oauth/token</code> - Token endpoint
    </div>
    <div class="endpoint">
        <span class="method post">POST</span>
        <code>/oauth/revoke</code> - Token revocation endpoint
    </div>
    <div class="endpoint">
        <span class="method get">GET</span>
        <code>/oauth/userinfo</code> - UserInfo endpoint
    </div>

    <h2>Protected API Endpoints</h2>
    <div class="endpoint">
        <span class="method get">GET</span>
        <code>/api/public</code> - Public endpoint (no auth required)
    </div>
    <div class="endpoint">
        <span class="method get">GET</span>
        <code>/api/protected</code> - Protected endpoint (requires valid token)
    </div>
    <div class="endpoint">
        <span class="method get">GET</span>
        <code>/api/profile</code> - Profile endpoint (requires 'profile' scope)
    </div>

    <h2>Admin Endpoints</h2>
    <div class="endpoint">
        <span class="method post">POST</span>
        <code>/admin/clients</code> - Register a new OAuth client
    </div>
    <div class="endpoint">
        <span class="method post">POST</span>
        <code>/admin/users</code> - Create a new user
    </div>

    <h2>Supported Grant Types</h2>
    <ul>
        <li><strong>authorization_code</strong> - Authorization Code Grant</li>
        <li><strong>client_credentials</strong> - Client Credentials Grant</li>
        <li><strong>password</strong> - Resource Owner Password Credentials Grant</li>
        <li><strong>refresh_token</strong> - Refresh Token Grant</li>
    </ul>

    <h2>Quick Start Examples</h2>

    <h3>1. Client Credentials Grant</h3>
    <pre>curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "scope=read write"</pre>

    <h3>2. Password Grant</h3>
    <pre>curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=password" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "username=demo" \
  -d "password=demo123" \
  -d "scope=read profile"</pre>

    <h3>3. Authorization Code Grant</h3>
    <p>Navigate to:</p>
    <pre>http://localhost:8080/oauth/authorize?response_type=code&client_id=YOUR_CLIENT_ID&redirect_uri=http://localhost:3000/callback&scope=read%20profile&state=xyz</pre>

    <h3>4. Access Protected Resource</h3>
    <pre>curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  http://localhost:8080/api/protected</pre>

    <h3>5. Refresh Token</h3>
    <pre>curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=refresh_token" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "refresh_token=YOUR_REFRESH_TOKEN"</pre>

    <h2>Demo Credentials</h2>
    <p><strong>User:</strong> demo / demo123</p>
    <p><strong>Client ID & Secret:</strong> Check server logs on startup</p>
</body>
</html>`))
}
