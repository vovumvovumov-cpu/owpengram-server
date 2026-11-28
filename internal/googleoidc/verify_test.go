package googleoidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVerifierAcceptsVerifiedGoogleIdentity(t *testing.T) {
	key, server, verifier := newTestVerifier(t)
	defer server.Close()
	now := time.Now().UTC().Truncate(time.Second)
	token := signedToken(t, key, "kid-1", map[string]any{
		"iss": "https://accounts.google.com", "aud": "zentrogram-client",
		"sub": "google-sub-123", "nonce": "nonce-123", "email": "Person@Example.com", "email_verified": true,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	claims, err := verifier.Verify(context.Background(), token, "nonce-123")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if claims.Subject != "google-sub-123" || claims.Email != "person@example.com" || !claims.EmailVerified {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestVerifierRejectsUntrustedClaimsAndTampering(t *testing.T) {
	key, server, verifier := newTestVerifier(t)
	defer server.Close()
	now := time.Now().UTC().Truncate(time.Second)
	base := map[string]any{
		"iss": "https://accounts.google.com", "aud": "zentrogram-client",
		"sub": "google-sub-123", "nonce": "nonce-123", "email": "person@example.com", "email_verified": true,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	cases := []struct {
		name string
		edit func(map[string]any)
	}{
		{"wrong audience", func(c map[string]any) { c["aud"] = "another-client" }},
		{"unverified email", func(c map[string]any) { c["email_verified"] = false }},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://evil.example" }},
		{"missing subject", func(c map[string]any) { delete(c, "sub") }},
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-time.Hour).Unix() }},
		{"future issued", func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := make(map[string]any, len(base))
			for k, v := range base { claims[k] = v }
			tc.edit(claims)
			token := signedToken(t, key, "kid-1", claims)
			if _, err := verifier.Verify(context.Background(), token, "nonce-123"); err == nil {
				t.Fatal("Verify() unexpectedly accepted invalid claims")
			}
		})
	}
	token := signedToken(t, key, "kid-1", base)
	parts := strings.Split(token, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://accounts.google.com"}`))
	if _, err := verifier.Verify(context.Background(), strings.Join(parts, "."), "nonce-123"); err == nil {
		t.Fatal("Verify() unexpectedly accepted modified payload")
	}
}

func TestVerifierRequiresAuthorizedPartyForMultipleAudiences(t *testing.T) {
	key, server, verifier := newTestVerifier(t)
	defer server.Close()
	now := time.Now().UTC().Truncate(time.Second)
	claims := map[string]any{
		"iss": "accounts.google.com", "aud": []string{"zentrogram-client", "other-client"},
		"sub": "google-sub-123", "nonce": "nonce-123", "email": "person@example.com", "email_verified": true,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	if _, err := verifier.Verify(context.Background(), signedToken(t, key, "kid-1", claims), "nonce-123"); err == nil {
		t.Fatal("multi-audience token without azp was accepted")
	}
	claims["azp"] = "zentrogram-client"
	if _, err := verifier.Verify(context.Background(), signedToken(t, key, "kid-1", claims), "nonce-123"); err != nil {
		t.Fatalf("valid azp token rejected: %v", err)
	}
}

func newTestVerifier(t *testing.T) (*rsa.PrivateKey, *httptest.Server, *Verifier) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil { t.Fatal(err) }
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	eBytes := big.NewInt(int64(key.E)).Bytes()
	e := base64.RawURLEncoding.EncodeToString(eBytes)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty":"RSA", "kid":"kid-1", "alg":"RS256", "use":"sig", "n":n, "e":e,
		}}})
	}))
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test-only self-signed JWKS endpoint
	verifier, err := NewVerifier(Config{
		ClientID: "zentrogram-client", JWKSURL: server.URL, HTTPClient: client,
		Now: time.Now,
	})
	if err != nil { t.Fatal(err) }
	return key, server, verifier
}

func signedToken(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg":"RS256", "kid":kid, "typ":"JWT"})
	payload, err := json.Marshal(claims)
	if err != nil { t.Fatal(err) }
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil { t.Fatal(err) }
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}

