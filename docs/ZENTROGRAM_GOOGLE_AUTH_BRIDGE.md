# Zentrogram Google-only authentication bridge

Status: protocol proposal; this document does not enable Google login by itself.

## Product requirement

Zentrogram registration is Google-only. The client must never ask for a Google password, a virtual phone number, or an OTP. Existing MTProto auth keys and the server's normal authorization lifecycle remain authoritative after sign-in.

Google OAuth authenticates a Google identity; it does not itself create an OwpenGram user or an MTProto authorization. The bridge below connects those two trust domains.

## Trust boundaries and flow

1. Desktop generates a cryptographically random `state` and PKCE verifier/challenge, then opens the Zentrogram website's Google sign-in URL in the system browser.
2. Website performs Authorization Code + PKCE with Google. The OAuth callback validates the Google OIDC response server-side: signature via Google's published JWKS, exact issuer, configured audience, expiry/issued-at, nonce, and `email_verified == true`.
3. Website creates a short-lived, signed Zentrogram handoff assertion. Claims: fixed issuer, audience `zentrogram-mtproto`, Google `sub`, verified email, bounded issued-at/expiry (<= 2 minutes), random `jti`, and the initiating desktop `state` hash. Do not put access/refresh tokens or Google credentials in it.
4. Website redirects only to the registered Zentrogram native callback URI with the one-time handoff and state. Desktop checks state and exchanges the handoff over TLS with the OwpenGram bridge endpoint. The handoff is never accepted as a URL parameter by the MTProto RPC itself.
5. OwpenGram verifies the handoff signature against a pinned/configured public key, issuer, audience, timestamps, state binding, verified-email claim, and key ID. It atomically consumes `jti`; replay is rejected.
6. OwpenGram resolves the account by Google `sub` (never by email alone). If no mapping exists, it creates a normal user row with an empty phone identity and a verified profile email, then stores a unique Google-sub mapping. Account creation and mapping insertion must be transactional and race-safe.
7. The bridge returns a short-lived, opaque, single-use login grant bound to the current MTProto auth-key/session challenge. Desktop submits it using a dedicated MTProto auth method. The server consumes the grant and calls the existing `AuthService.BindVerifiedLogin` for the resolved user ID, completing the normal MTProto authorization.
8. The desktop receives the standard authorization result and continues through existing updates/session handling.

## Implemented foundation in this branch

- Added `internal/googleoidc`: a reusable Google ID-token verifier that accepts RS256 only, refreshes Google JWKS keys, checks signature, issuer, audience/authorized party, expiry/issued-at, exact OAuth nonce, non-empty stable `sub`, and `email_verified=true`.
- Added focused tests for valid tokens, signature tampering, wrong issuer/audience, unverified email, expiry, future issue time, and multi-audience `azp` handling.
- Added a focused GitHub Actions workflow running `go test -race ./internal/googleoidc`.

This verifier is not yet wired into the website callback or OwpenGram login path. It is a security primitive, not an end-to-end Google login implementation.

## Required server-side work

- Add a durable Google identity store keyed by the exact OIDC `sub`, with a unique constraint. Email is profile metadata, not the primary key.
- Add a durable one-time assertion/grant store with atomic consume semantics and expiry cleanup. A process-local map is insufficient in multi-instance or restart scenarios.
- Add a Google handoff verifier with pinned issuer/audience/key ID and strict claim validation. Never trust a client-supplied email or an unsigned JWT.
- Add a bridge endpoint protected by TLS, strict body limits, rate limits, and generic errors. Do not log bearer assertions, grants, or raw Google tokens.
- Add a dedicated MTProto auth method in the shared TL schema/protocol library and regenerate Go + C++ bindings. It must bind the grant to the current auth-key/session and call `BindVerifiedLogin`; it must not accept an arbitrary user ID from the client.
- Create the account and identity mapping transactionally. Concurrent first logins for the same `sub` must converge to one account.
- Do not automatically merge an existing account solely because its email matches. Any migration/link operation needs proof of control of both identities or an explicit migration policy.
- Keep phone/OTP registration disabled in the Zentrogram product UI only after the Google bridge is deployed and tested end-to-end. The server's legacy methods may remain for compatibility until migration is complete.

## Required website work

- Keep Google OAuth Authorization Code flow server-side; validate OIDC nonce and verified email.
- Add PKCE/state binding from the desktop initiation through the callback.
- Sign a narrowly scoped, short-lived handoff assertion with a dedicated signing key. Keep the private key only in the website secret store; configure the matching public key on OwpenGram.
- Redirect only to a fixed allow-listed native callback URI. Never accept arbitrary redirect URLs.
- Never expose Google client secrets, signing keys, or refresh tokens to the desktop.

## Required desktop work

- Replace the virtual-number screen with a single “Continue with Google” action.
- Generate state + PKCE verifier using the platform CSPRNG; open the system browser.
- Register and validate the native callback scheme on Windows/macOS/Linux/Android.
- Exchange the callback handoff over TLS, then submit the returned one-time grant via the new MTProto auth method.
- Handle cancellation, expired handoffs, duplicate callbacks, browser errors, and account logout. Do not persist the handoff or grant beyond the exchange.

## Acceptance tests (all required before enabling Google-only sign-in)

- Reject wrong issuer, audience, signature, key ID, expired/future assertion, unverified email, missing subject, malformed claims, and oversized payloads.
- Reject replayed `jti`, wrong state, wrong auth-key/session binding, expired grant, and grants consumed by another session.
- Concurrent first sign-ins for one Google `sub` create exactly one user and one mapping.
- Different Google `sub` values never merge merely because their email strings match.
- Successful Google login creates/loads one OwpenGram account and a normal MTProto authorization; restart/reconnect preserves the account.
- Website and desktop cancellation/error paths do not leave pending accounts or reusable grants.
- Verify Windows, macOS, Linux, and Android builds plus an end-to-end test against a deployed staging server.

## Deployment gates

Google login must remain marked unavailable until all acceptance tests pass, website and server signing keys are configured, Google OAuth redirect URIs are registered, TLS is enabled, and a staging end-to-end login has succeeded. No draft PR in this branch should be merged as a claim of production readiness.

## Confirmed OwpenGram integration seam (repository inspection)

The existing MTProto login path already contains the server-side authorization transition needed after a strong external identity proof:

- `internal/rpc/auth.go:onAuthFinishPasskeyLogin` verifies a passkey assertion, calls `r.deps.Auth.BindVerifiedLogin(ctx, r.authzFromCtx(ctx), userID)`, then updates the auth-user cache and binds the live session with `setAuthUserCache` / `bindSessionUser`.
- `internal/rpc/deps.go:AuthService` exposes `BindVerifiedLogin`, `Authorization`, and `AuthKeyClientInfo`. The Google flow must reuse this authorization transition only after the one-time handoff has been verified and consumed.
- `internal/app/auth/service.go:BindVerifiedLogin` loads the target user, rejects missing/deleted/system users, clears password-pending state, and delegates to the existing durable auth-key bind operation.
- `internal/telegramloginhttp/handler.go` demonstrates the server's public HTTP adapter pattern: a dedicated package owns a private `http.ServeMux`, validates dependencies in `NewHandler`, and is mounted by the server. It is an OIDC provider for Telegram Login, not a Google sign-in callback and must not be mistaken for one.
- Passkey's durable credential store is separate from its short-lived in-memory challenge store (`internal/store/passkey.go`, wired in `cmd/telesrv/main.go`). Google identity mapping and handoff consumption need durable, uniqueness-enforced storage; the in-memory passkey challenge implementation is not an acceptable substitute for cross-instance one-time grants.

### Required implementation order

1. Add a durable Google identity store with a unique index on Google `sub`, and an explicit account-linking policy. Do not silently link by email, even when Google reports it verified.
2. Add durable one-time handoff/grant records with expiry, unique `jti`, atomic consume, and binding to the initiating MTProto authorization key. A grant must not be transferable to another key or replayable on another server instance.
3. Add a dedicated HTTP callback/consume adapter that invokes the existing Google ID-token verifier and creates the signed handoff only after validating server-side OAuth state and nonce.
4. Add a dedicated MTProto auth method for exchanging the one-time grant. On success, resolve/create the mapped Zentrogram user and reuse the same authorization/session finalization sequence as `onAuthFinishPasskeyLogin`; never accept a browser-supplied user ID.
5. Add race, replay, expiry, wrong-auth-key, cross-instance, deleted-user, and account-linking tests before changing Desktop UI.

No Google-to-MTProto account mapping, one-time grant storage, HTTP callback, MTProto RPC method, or Desktop integration is implemented by this PR yet. The verifier is a tested foundation only.
