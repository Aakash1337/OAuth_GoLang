# OAuth 2.0 Server in Go

A complete OAuth 2.0 authorization server implementation in Go, built from scratch without relying on OAuth libraries.

## Features

- **Multiple Grant Types**
  - Authorization Code Grant
  - Client Credentials Grant
  - Resource Owner Password Credentials Grant
  - Refresh Token Grant

- **Token Management**
  - JWT-based Access Tokens
  - Opaque Refresh Tokens
  - Token Revocation
  - Configurable Token Expiration

- **Security**
  - Secure Password Hashing (bcrypt)
  - Client Secret Hashing
  - PKCE Support Ready
  - Scope-based Authorization

- **OpenID Connect Compatible**
  - UserInfo Endpoint
  - Standard Scopes (openid, profile, email)

## Project Structure

```
.
├── main.go              # Example server with all endpoints
├── models/
│   └── models.go        # Data structures for OAuth entities
├── oauth/
│   ├── server.go        # OAuth server implementation
│   └── server_test.go   # OAuth server tests
├── token/
│   ├── jwt.go           # JWT token generation and validation
│   └── jwt_test.go      # Token tests
├── storage/
│   └── storage.go       # In-memory storage implementation
├── middleware/
│   └── auth.go          # Authentication middleware
└── go.mod               # Go module definition
```

## Quick Start

### 1. Run the Server

```bash
go run main.go
```

The server starts on `http://localhost:8080` with demo credentials logged to console.

### 2. Get an Access Token

**Client Credentials Grant:**
```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "scope=read write"
```

**Password Grant:**
```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=password" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "username=demo" \
  -d "password=demo123" \
  -d "scope=read profile"
```

### 3. Access Protected Resources

```bash
curl -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  http://localhost:8080/api/protected
```

### 4. Refresh an Access Token

```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=refresh_token" \
  -d "client_id=YOUR_CLIENT_ID" \
  -d "client_secret=YOUR_CLIENT_SECRET" \
  -d "refresh_token=YOUR_REFRESH_TOKEN"
```

## API Endpoints

### OAuth Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/oauth/authorize` | GET/POST | Authorization endpoint for authorization code flow |
| `/oauth/token` | POST | Token endpoint for all grant types |
| `/oauth/revoke` | POST | Token revocation endpoint |
| `/oauth/userinfo` | GET | UserInfo endpoint (requires authentication) |

### Protected API Endpoints

| Endpoint | Method | Required Scope | Description |
|----------|--------|----------------|-------------|
| `/api/public` | GET | None | Public endpoint |
| `/api/protected` | GET | Any valid token | Protected endpoint |
| `/api/profile` | GET | `profile` | Profile information |

### Admin Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/admin/clients` | POST | Register a new OAuth client |
| `/admin/users` | POST | Create a new user |

## Grant Types

### Authorization Code Grant

Best for server-side applications where the client secret can be kept confidential.

1. Redirect user to authorize:
```
GET /oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=REDIRECT_URI&scope=read%20profile&state=STATE
```

2. User authenticates and authorizes

3. Exchange code for tokens:
```bash
curl -X POST /oauth/token \
  -d "grant_type=authorization_code" \
  -d "code=AUTHORIZATION_CODE" \
  -d "redirect_uri=REDIRECT_URI" \
  -d "client_id=CLIENT_ID" \
  -d "client_secret=CLIENT_SECRET"
```

### Client Credentials Grant

For machine-to-machine authentication where no user context is needed.

```bash
curl -X POST /oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=CLIENT_ID" \
  -d "client_secret=CLIENT_SECRET" \
  -d "scope=read write"
```

### Password Grant

For trusted first-party applications (not recommended for third-party apps).

```bash
curl -X POST /oauth/token \
  -d "grant_type=password" \
  -d "client_id=CLIENT_ID" \
  -d "client_secret=CLIENT_SECRET" \
  -d "username=USER" \
  -d "password=PASS"
```

### Refresh Token Grant

Exchange a refresh token for a new access token.

```bash
curl -X POST /oauth/token \
  -d "grant_type=refresh_token" \
  -d "client_id=CLIENT_ID" \
  -d "client_secret=CLIENT_SECRET" \
  -d "refresh_token=REFRESH_TOKEN"
```

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `OAUTH_SECRET_KEY` | `your-super-secret-key...` | JWT signing key |
| `PORT` | `8080` | Server port |

### Token Configuration

Default token durations (configurable in `token/jwt.go`):
- Access Token: 1 hour
- Refresh Token: 7 days
- Authorization Code: 10 minutes

## Security Considerations

1. **Secret Key**: Always set a strong `OAUTH_SECRET_KEY` in production
2. **HTTPS**: Use HTTPS in production to protect tokens in transit
3. **Client Secrets**: Store client secrets securely; they're hashed with bcrypt
4. **Scope Validation**: Always request minimum required scopes
5. **Token Storage**: Store refresh tokens securely on the client side

## Testing

Run all tests:
```bash
go test ./...
```

Run tests with coverage:
```bash
go test -cover ./...
```

## Extending the Implementation

### Adding a Database

Replace `storage.MemoryStorage` with your own implementation of the `storage.Storage` interface:

```go
type Storage interface {
    // User operations
    CreateUser(username, email, password string) (*models.User, error)
    GetUserByID(id string) (*models.User, error)
    // ... other methods
}
```

### Adding Custom Scopes

Add new scopes in `models/models.go`:

```go
const (
    ScopeCustom Scope = "custom"
)
```

### Adding PKCE Support

PKCE (Proof Key for Code Exchange) can be added by:
1. Adding `code_challenge` and `code_challenge_method` to `AuthorizationCode`
2. Validating `code_verifier` in the token endpoint

## License

MIT License
