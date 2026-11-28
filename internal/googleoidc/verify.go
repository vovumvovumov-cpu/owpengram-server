// Package googleoidc verifies Google OpenID Connect ID tokens without trusting
// browser-supplied profile fields. It intentionally accepts only RS256 tokens
// signed by keys fetched from Google's published JWKS endpoint.
package googleoidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"
	defaultMaxBody = 1 << 20
)

var ErrInvalidToken = errors.New("google oidc: invalid id token")

type Claims struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Picture       string
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

type Config struct {
	ClientID  string
	JWKSURL   string
	HTTPClient *http.Client
	Now       func() time.Time
	ClockSkew time.Duration
}

type Verifier struct {
	clientID string
	jwksURL  string
	client   *http.Client
	now      func() time.Time
	skew     time.Duration

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	keysUntil time.Time
}

type jwksDocument struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

type tokenHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type tokenClaims struct {
	Issuer        string          `json:"iss"`
	Audience      json.RawMessage `json:"aud"`
	Authorized    string          `json:"azp"`\n\tNonce         string          `json:"nonce"`
	Subject       string          `json:"sub"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
	Name          string          `json:"name"`
	Picture       string          `json:"picture"`
	IssuedAt      int64           `json:"iat"`
	ExpiresAt     int64           `json:"exp"`
}

func NewVerifier(cfg Config) (*Verifier, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("google oidc: client id is required")
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = defaultJWKSURL
	}
	if !strings.HasPrefix(cfg.JWKSURL, "https://") {
		return nil, errors.New("google oidc: jwks url must use https")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = 60 * time.Second
	}
	if cfg.ClockSkew < 0 || cfg.ClockSkew > 5*time.Minute {
		return nil, errors.New("google oidc: clock skew outside allowed range")
	}
	return &Verifier{clientID: cfg.ClientID, jwksURL: cfg.JWKSURL, client: cfg.HTTPClient, now: cfg.Now, skew: cfg.ClockSkew}, nil
}

// Verify validates the Google ID token and requires the nonce generated for this OAuth attempt.\nfunc (v *Verifier) Verify(ctx context.Context, raw, expectedNonce string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || len(raw) > 32<<10 {
		return Claims{}, ErrInvalidToken
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var header tokenHeader
	if json.Unmarshal(headerBytes, &header) != nil || header.Algorithm != "RS256" || header.KeyID == "" || (header.Type != "" && header.Type != "JWT") {
		return Claims{}, ErrInvalidToken
	}
	key, err := v.key(ctx, header.KeyID, false)
	if err != nil {
		// Google rotates keys. An unknown kid triggers one forced refresh.
		key, err = v.key(ctx, header.KeyID, true)
		if err != nil {
			return Claims{}, ErrInvalidToken
		}
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return Claims{}, ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var claims tokenClaims
	if json.Unmarshal(payload, &claims) != nil {
		return Claims{}, ErrInvalidToken
	}
	now := v.now()
	if (claims.Issuer != "https://accounts.google.com" && claims.Issuer != "accounts.google.com") ||
		!validAudience(claims.Audience, v.clientID, claims.Authorized) ||
		strings.TrimSpace(claims.Subject) == "" || len(claims.Subject) > 255 ||\n\t\texpectedNonce == "" || claims.Nonce == "" || claims.Nonce != expectedNonce ||
		strings.TrimSpace(claims.Email) == "" || len(claims.Email) > 320 ||
		!claims.EmailVerified || claims.IssuedAt <= 0 || claims.ExpiresAt <= 0 {
		return Claims{}, ErrInvalidToken
	}
	issued := time.Unix(claims.IssuedAt, 0)
	expires := time.Unix(claims.ExpiresAt, 0)
	if issued.After(now.Add(v.skew)) || !expires.After(now.Add(-v.skew)) || !expires.After(issued) || expires.Sub(issued) > 2*time.Hour {
		return Claims{}, ErrInvalidToken
	}
	return Claims{
		Subject: claims.Subject, Email: strings.ToLower(strings.TrimSpace(claims.Email)),
		EmailVerified: claims.EmailVerified, Name: claims.Name, Picture: claims.Picture,
		IssuedAt: issued, ExpiresAt: expires,
	}, nil
}

func validAudience(raw json.RawMessage, expected, authorized string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == expected && (authorized == "" || authorized == expected)
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || len(many) == 0 {
		return false
	}
	found := false
	for _, audience := range many {
		if audience == expected {
			found = true
		}
	}
	// A token with multiple audiences must carry azp equal to this client.
	if !found {\n\t\treturn false\n\t}\n\tif len(many) > 1 {\n\t\treturn authorized == expected\n\t}\n\treturn authorized == "" || authorized == expected
}

func (v *Verifier) key(ctx context.Context, kid string, force bool) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !force && v.now().Before(v.keysUntil) {
		if key := v.keys[kid]; key != nil {
			return key, nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch google jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Request == nil || resp.Request.URL.Scheme != "https" {
		return nil, fmt.Errorf("fetch google jwks: http status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxBody+1))
	if err != nil || len(body) > defaultMaxBody {
		return nil, errors.New("google oidc: jwks response too large or unreadable")
	}
	var document jwksDocument
	if json.Unmarshal(body, &document) != nil || len(document.Keys) == 0 {
		return nil, errors.New("google oidc: malformed jwks")
	}
	keys := make(map[string]*rsa.PublicKey, len(document.Keys))
	for _, item := range document.Keys {
		if item.Kty != "RSA" || (item.Alg != "" && item.Alg != "RS256") || (item.Use != "" && item.Use != "sig") || item.Kid == "" {
			continue
		}
		nBytes, nErr := base64.RawURLEncoding.DecodeString(item.N)
		eBytes, eErr := base64.RawURLEncoding.DecodeString(item.E)
		if nErr != nil || eErr != nil || len(nBytes) < 256 || len(eBytes) == 0 || len(eBytes) > 4 {
			continue
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		n := new(big.Int).SetBytes(nBytes)
		if e < 3 || e%2 == 0 || n.BitLen() < 2048 {
			continue
		}
		keys[item.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	if len(keys) == 0 {
		return nil, errors.New("google oidc: no acceptable signing keys")
	}
	v.keys = keys
	v.keysUntil = v.now().Add(time.Hour)
	if key := keys[kid]; key != nil {
		return key, nil
	}
	return nil, x509.ErrNotSupported
}
