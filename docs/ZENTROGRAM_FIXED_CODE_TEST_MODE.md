# Zentrogram MTProto fixed-code test mode

This branch adds an opt-in fixed OTP for **synthetic email-signup identities only**.
It does not change ordinary phone login or ordinary email second-factor login.

## Configuration for an isolated test instance

Set these variables on the OwpenGram server:

```dotenv
TELESRV_EMAIL_SIGNUP_ENABLE=true
TELESRV_LOGIN_EMAIL_CODE_LENGTH=5
TELESRV_EMAIL_CODE_DELIVERY_PROVIDER=webhook
TELESRV_OTP_WEBHOOK_URL=https://YOUR-ZENTROGRAM-SITE/api/otp/webhook
TELESRV_OTP_WEBHOOK_SECRET=THE_SAME_RANDOM_SECRET_AS_THE_SITE
TELESRV_EMAIL_SIGNUP_TEST_MODE=true
TELESRV_EMAIL_SIGNUP_TEST_FIXED_CODE=66666
```

The website must have the matching `OTP_WEBHOOK_SECRET`. Keep the shared secret in
the server/site environment settings; do not commit it or paste it into chat.

When the mode is enabled, the server uses the configured fixed code only when
the MTProto phone value decodes as an email-signup synthetic identity. The
existing webhook delivery, code hash, expiry, attempt limit, and MTProto
`auth.signIn` verification flow remain in place. All other login OTPs remain
random.

## Safety

- Default is disabled (`TELESRV_EMAIL_SIGNUP_TEST_MODE=false`).
- Configuration validation requires email-signup mode and a numeric fixed code
  whose length matches `TELESRV_LOGIN_EMAIL_CODE_LENGTH`.
- Never enable this mode on a public or production server: a fixed OTP is
  predictable by design.
- Use only Zentrogram-owned synthetic identities ending in
  `@zentrogram.invalid`; this is not a service for receiving third-party OTPs.
- Disable the test mode and restart the server before any public deployment.

## Scope and status

This branch contains source/configuration changes only. It has not been built,
tested, deployed, or connected to a live Zentrogram website yet.
