# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v0.18.1] — 2026-12-27

### Security

- Go 1.27.5 (fixes GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in
  `encoding/json`, `net/http` and `net/http/internal/http2`): every module and `go.work` declare
  `go 1.27.5`; consumers need Go >= 1.27.5.
- `golang.org/x/net` v0.65.0 (fixes GO-2026-7051 and GO-2026-7052), with
  `golang.org/x/crypto` v0.62.0, `golang.org/x/sys` v0.51.0 and `golang.org/x/text` v0.45.0.

### Changed

- `adapters/otel` and `adapters/pgx`: OpenTelemetry v1.48.0.
- Tooling: `actions/upload-pages-artifact` v5.0.1.

## [v0.18.0] — 2026-11-14

### Added

- `Config.SPAOrigins`: single-page applications served from another same-site host that is not a
  parent of `PublicOrigin` (for example `https://app.example.com` for a `PublicOrigin` of
  `https://auth.example.com`, or a loopback development server) keep cookie sessions. They require
  `SingleTenant`. On SPA-safe routes the cross-site gate accepts `Sec-Fetch-Site: same-site` from
  exactly those origins (on the `Origin` header, never a `Referer`), and those routes answer them
  with credentialed CORS. Sessions stay `HttpOnly` cookies: only `Content-Type` is an allowed request header and no
  token header is exposed. `Pages` entries, `AfterLogin`, `MFA` and `Reauth` included, and
  `return_to` may target a SPA origin. `New` refuses cross-site, templated, parent-domain,
  duplicate or colliding SPA origins, SPA origins combined with `Insecure.SharedCookieDomain`, and
  SPA origins under a multi-tenant tenancy.
- `PasskeyModule.RPID`: an explicit passkey relying party id (the `PublicOrigin` host or a parent
  domain) so that a SPA on a sibling host can run WebAuthn ceremonies. Refused under
  `TenantBySubdomain`. Changing it invalidates existing passkeys.

### Security

- SPA origins no longer reach `/auth/resource-token`, `/auth/mfa/totp/enroll`,
  `/auth/mfa/totp/confirm` or `/auth/mfa/recovery-codes/regenerate`: these endpoints return a
  bearer token, an enrolment secret or recovery codes in the response body, so they now answer a
  SPA with neither CORS headers nor a same-site CSRF pass. They remain available same-origin.
- `Config.SPAOrigins` is restricted to `SingleTenant`, refuses a parent domain of `PublicOrigin`
  (including the registrable apex), and refuses `Insecure.SharedCookieDomain`. This keeps a SPA
  origin from becoming a deployment-wide credential reader or from receiving a shared session
  cookie on its own host.

### Changed

- Go 1.27.4 (fixes GO-2026-6859 in `net/http`): every module and `go.work` declare `go 1.27.4`; consumers need Go >= 1.27.4.
- Dependencies: `golang.org/x/crypto` v0.59.0, `golang.org/x/text` v0.44.0, `jackc/pgx/v5` v5.13.0, `testcontainers-go` v0.45.0.

- Every module (core, `adapters/pgx`, `adapters/otel`, `tools`) and `go.work` now declare
  `go 1.27.3`; the separate `toolchain` directive is dropped. Consumers need Go >= 1.27.3.
- `adapters/pgx`: `ebitengine/purego` v0.11.3.
- Tooling: govulncheck v1.9.0, Hugo 0.169.0 for the docs site, `actions/upload-artifact` v7.0.2.

## [v0.17.4] — 2026-11-02

Dependency maintenance release. No public API or behavior changes.

### Changed

- Core: `fxamacker/cbor/v2` v2.10.0, `golang.org/x/crypto` v0.58.0, `golang.org/x/net` v0.62.0,
  `golang.org/x/text` v0.43.0, `golang.org/x/sys` v0.49.0.
- `adapters/pgx`: `jackc/pgx/v5` v5.12.0, OpenTelemetry v1.47.0 and refreshed test-container
  dependencies.
- `adapters/otel`: OpenTelemetry (`otel`, `otel/sdk`, `otel/metric`, `otel/trace`) v1.47.0.

## [v0.17.3] — 2026-10-23

Patch release for `adapters/pgx` users running `SingleTenant`. No public API changes; every
single-tenant PostgreSQL deployment should upgrade.

### Fixed

- `adapters/pgx`: under `SingleTenant`, the refresh-token, API-key and stateful-session stores read
  the single tenant back as an invalid tenant id. Every JWT renewal and every API-key check failed
  with 503 `unavailable` once PostgreSQL held the data, and the revocation feeds of both stores
  failed to read. The store contract suites now cover the single tenant.

## [v0.17.2] — 2026-10-21

Security patch release. It fixes two Medium findings of the October 2026 audit and moves the
toolchain to go1.26.10. No public API changes; every consumer should upgrade.

### Security

- `POST /phone/verify/request`, `POST /email/change` and `POST /recovery-email` are now budgeted per
  recipient as well as per client. One account rotating its source address could previously send
  an unbounded number of texts or links to a single phone number or address (SMS and e-mail
  bombing, toll fraud). The recipient bucket uses the `CodeRequestIdentifier` budget and is charged
  after authentication and the sensitive gate, so an unauthenticated caller cannot drain it.
- With `JWT(TenantKeys())`, a session token whose `tid` names another tenant than the one the
  request resolved to is refused before any key lookup. A forged token previously made each
  unauthenticated `GET /session`, `POST /logout` or `POST /resource-token` read the keys store for
  the named tenant. `POST /logout` also only clears a credential of another tenant instead of
  revoking its family.

### Changed

- Every module's `toolchain` directive is go1.26.10, which fixes GO-2026-6809 in `crypto/x509`
  (reachable from the outbound client and the breach check).

## [v0.17.1] — 2026-10-20

Patch release with no library code or API change. It ships the test-suite fixes that make the CI
matrix pass on Linux, macOS and Windows.

### Fixed

- Tests resolve `localhost` on IPv6-only runners and read `go.mod` through CRLF checkouts on Windows.
- `.gitattributes` forces LF checkouts on every OS.
- The worker-count, reap and wiring tests settle their baseline before counting, never truncate the
  goroutine dump, and check joins without a race.

## [v0.17.0] — 2026-10-20

v0.17.0 is a breaking, misuse-resistant redesign. A deployment is one validated composition object
(`egauth.New`) and the application's routes are declared through `Auth.Routes`. Read "Upgrading"
before deploying: **every user logs in again**.

### Added

- `egauth.New`, `egauth.Config`, `egauth.Auth`: the single construction path. `New` validates every
  field from its tag and returns all problems joined, checks store durability, the schema, the
  KEK against existing data, the limiter, MFA enrollment against enabled modules and any v0.16
  secret still awaiting `egauth.UpgradeSecretsV016`.
- `Auth.Routes` with `Protect`, `Optional`, `ProtectAPI`, `Public` and `Build`: a deny-by-default
  builder that mounts the auth endpoints from `BasePath` and answers 404 to everything undeclared.
  Requirements are `RequireAnyRole`, `RequireAllRoles`, the matching scope and group forms,
  `RequireMFA`, `RequireFreshAuth`, `RequireFactor` and `AcceptMustChange`; session-only
  requirements do not compile on `ProtectAPI`.
- `egauth.Principal`, passed to handlers as an argument, and the `principal` package
  (`Subject`, `Caller`, `TenantID`, `Factor`, `SessionAttrs`).
- Facades that enforce authorization themselves: `Auth.Accounts`, `Auth.Tenants`, `Auth.APIKeys`
  and `Auth.System`.
- `egauth.NewResourceServer` and `egauth.APIRoutes` for services that only verify tokens.
- `egauth.InsecureOptOuts` and `egauth.ResourceInsecure`: every weakening of a default, each with a
  written reason, listed by `Auth.Posture`.
- A single multi-factor handshake. Enrollment is read from stored state (a confirmed TOTP or an
  active passkey), never from configuration, and recovery codes exist only while one of those does.
- A per-subject security epoch bumped in the same transaction as every security mutation and
  sealed into every artefact, so revocation does not depend on event fan-out.
- Delivery with one method per message kind (`EmailDeliverer`, `SMSDeliverer`); a kind added in a
  later release is a compile error. Link and code values render as `REDACTED` under every `fmt` verb and in `slog`.
- Packages: `kek` (versioned, associated data mandatory), `signing`, `store/*` with memory and pgx
  implementations and contract suites, `federation` and `federation/providers`, `memstore`,
  `egauthtest`, `webauthntest`, `adapters/pgx/pgxstore`.
- Documentation guards (`tools/doclint`), static guards (`tools/archtest`) and behavioural
  journeys (`internal/journeytest`); see CONTRIBUTING.md.

### Changed

- **Session cutover (D4).** v0.17 artefacts live in new tables. Every v0.16 refresh family,
  stateful session and access JWT stops working, so every user logs in again. Passwords, TOTP,
  passkeys, OAuth links, API keys and signing keys carry over.
- **Registration creates no account until the email is verified (D5).** `POST /register` always
  answers `202`, and the account exists only once the emailed link is confirmed. This closes
  pre-account hijacking and the enumeration oracle of the previous `409 email_taken`.
- **Legacy secret upgrade.** Secrets sealed by v0.16 (TOTP, OAuth client secrets, tenant signing
  keys) must be re-sealed with associated data. `New` refuses to start until
  `egauth.UpgradeSecretsV016` has re-sealed every row.
- **Outstanding emailed links are invalidated.** Registration, password-reset, magic-link and
  email-change links issued by v0.16 do not work after the upgrade.
- Federated identities are never linked automatically to an existing account; linking is an
  authenticated, sensitive action.
- A security-revert link removes every factor, federated link and verified identifier added since
  the notice it came from, including what a hijacker added after it, and revokes the API keys
  created in that window. When that removes the
  account's last second factor, the account is disabled instead of mailing a password reset:
  mailbox access alone never yields a session past the second factor.
- `Auth.Close` returns within a bounded time: queued deliveries get a short grace period, then
  are cancelled and reported as `event.DeliveryFailed`, and a reaper pass in progress is cancelled
  and joined.
- `hashertest.MockHasher` takes a `T testing.TB`; a call whose function field is nil fails the
  test instead of only returning `ErrUndefined`.
- Argon2id derivations are capped at max(2, GOMAXPROCS) per process, shared by every
  `argon2.Hasher`; a waiting `Hash` or `Compare` returns `ctx.Err()` when its context ends.
- `kek.NewLocal` refuses every key committed to this repository (test fixtures and the keys former
  test helpers derived from string literals). `egauthtest.Config` draws a fresh KEK per call, and
  its opt-outs are refused by `New` once an origin or audience is not loopback.
- A federated link resolves only through the provider configuration it was made with (issuer,
  JWKS, token and userinfo URLs). `Tenants.SetOAuthProvider` returns `ErrProviderLinked` instead of
  re-pointing a name that holds links. Its errors are safe to show the tenant admin: a failed
  discovery no longer reports resolved addresses, and a store failure is `ErrStorageUnavailable`.
- Passkeys are registered with `residentKey: required` and user verification required, and
  usernameless login works for every passkey enrolled by v0.17. Passkeys enrolled by an earlier
  release may be non-discoverable and are reported as needing re-registration.
- Migrations are expand-only and idempotent. The contract migrations that drop the legacy tables
  ship in v0.18.

### Removed

- Packages: `webapp`, `tokens` (all, including `tokens/basic`), `sessions` (old), `identity` (old),
  `mfa` (old), `passkey` (old, including `passkey/passkeytest`, replaced by `webauthntest`),
  `oauth` (old, including `oauth/providers`, replaced by `federation/providers`), `otp`,
  `issuance`, `authflow`, `origin`, `revocation`, `janitor`, `health`, `ratelimit` (replaced by
  `store/limiter`), `keystore` (replaced by `kek` and `store/keys`), and the adapters
  `adapters/pgx/{identity,sessions,tokens,mfa,otp,passkey,oauth,keystore}` (replaced by
  `adapters/pgx/store/*`).
- `egauth.Actor` (replaced by `principal.Subject` and `egauth.Principal`), `ContextWithActor` and
  `ActorFromContext`; `egauth.Kind` is now `egauth.CredentialKind`.
- Every `With*` option and the `HandlerOption`, `AuthOption`, `StepUpOption`, `ProviderOption`,
  `ServiceOption` and `ManagerOption` types.
- `ValidateHandlerConfig` (both).
- `identity.ClaimsBuilder`, `mfa.StepUpClaimsBuilder`, `tokens.ClaimsProvider` and
  `ClaimsProviderFunc`, `RotationContext`.
- `issuance.Resolver`, `authflow.AccountValidator`, `passkey.AccountGate`,
  `NewIdentityAccountGate`, `identity.SessionStateReader`.
- `identity.AccountEraser` and `AccountRevoker`, `tokens.FamilyRevoker` and `NewAccountRevoker`,
  `keystore.TenantEraser`.
- Every `tokens.*FromContext`, `tokens.DenyInterim` and `ErrInterimDenied`, `Claims.Interim` and
  `IsInterim`.
- `ratelimit.Middleware`, `Wrap`, `ClientIP` and `KeyFunc`.
- `identity.Mailer` and `SMSSender`, replaced by `EmailDeliverer` and `SMSDeliverer`.
- `otp.WithOnVerified`.
- Every `SingleTenant` facade.
- `event.RedirectFallbackMisuse`.
- `keystore.Manager.SealSecret`, replaced by `Auth.Tenants().ImportKey`.
- `identity.Store.UpdateUser` and the verification-token methods.
- `passkey.ChallengeStore`, `passkey/memory.ChallengeStore` and
  `adapters/pgx/passkey.NewChallengeStore`.
- `passkey.Config.ResidentKey`, `CookieKey` and `InsecureNoChallengeStore`.
- `sessions.Service.BindUser` and `BindSession`, and `sessions.WithNoMaxLifetime`.
- `oauth.MemoryStore` and `oauth.SafeHTTPClient`.
- Every open path that accepted no associated data.
- `keystore.KEK` (struct), replaced by `kek.Local`.
- Pre-release shapes of the composition API: `Handler()`, `Protect()`, `Optional()`, `Instances`,
  `SingleProcess()`, `Replicated()`, `NoProxy()` (now `DirectClients()`), `Maintenance`, `External`,
  `Reap()`, `OutboundTransport`, `principal.System`, `principal/principaltest`, `RequireRoles`,
  `RequireScopes` and `RequireGroups` (now `RequireAny*` and `RequireAll*`), and `AcceptAPIKeys`
  (now `ProtectAPI`).

### Fixed

- Passkeys enrolled by egauth work with usernameless login: registration always asks for a
  resident key, and a client that rewrites the request is refused.
- The "remember me" choice survives every refresh on both session backends.
- Facades refuse the caller of a `ResourceServer` route with the new `ErrResourceTokenCaller`
  (`principal.CallerResourceToken`): a resource token could mint API keys or disable accounts.
- Facades refuse a session caller whose session was logged out, revoked or reissued with the new
  `ErrSessionEnded`, on both session backends.
- Access tokens whose `exp − iat` overflowed a `time.Duration` passed the `RecheckEvery` bound;
  `iat` and `exp` are now bounded and compared in seconds.

### Upgrading

1. Run `pgxstore.Migrate`. It is expand-only and idempotent, so it is safe to repeat and to run
   while v0.16 replicas still serve traffic.
2. Run `egauth.UpgradeSecretsV016(ctx, storage, legacy, newKEK)` once, where
   `legacy, err := kek.LegacyLocalV016(oldKey)`. `New`
   refuses to start until it is done. It is idempotent and reports every row it could not open
   with `ErrUpgradeIncomplete`.
3. Run `egauth.UpgradeIdentifiersV016(ctx, storage)` once, after draining the v0.16 replicas.
   It re-normalises every v0.16 email, phone and recovery email; `New` refuses to start until
   every account is checked. Identifiers it cannot make canonical are listed with
   `ErrIdentifiersHeld`; such an account stays readable by subject but only accepts protective
   changes (disabling, a security revert, a temporary password, removing a factor or an
   identifier, deletion; 409 `identifier_repair_required` otherwise) until the stored value is
   repaired.
4. Deploy. Every user logs in again, and outstanding emailed links are invalid. API keys,
   passwords, TOTP, passkeys, OAuth links and signing keys carry over. Passkeys report
   `needs_reregistration` only when they are legacy.
5. Replace the v0.16 wiring with `egauth.New` and `Auth.Routes`; `examples/fullstack` is the
   reference, and `ExampleNew` in the root package is the minimal configuration.
6. In v0.18 the contract migrations drop the legacy tables.

## [v0.16.1] — 2026-10-07

### Fixed

- **Passkeys enrolled by egauth now work with usernameless login.** Registration options only
  carried `userVerification`, so `residentKey` defaulted to `"discouraged"` and authenticators
  could create non-discoverable credentials. `BeginDiscoverableLogin` sends no
  `allowCredentials`, so the browser could not find such a credential and showed "No passkeys
  found". Registration now sends `residentKey: "required"` and `requireResidentKey: true` by
  default. Passkeys enrolled before this fix may be non-discoverable: delete and re-register them.

### Added

- `passkey.Config.ResidentKey`. The zero value means `required`. Set `Preferred` or
  `Discouraged` only for username-first deployments that must still enroll old security keys.

## [v0.16.0] — 2026-10-07

### Fixed

- **"Remember me" no longer lost on the first silent refresh.** The refresh cookie written at a
  `remember_me` login was persistent, but the tokens refresh handler and the auto-refresh
  middleware re-issued it as a session cookie on the first rotation, so users had to sign in
  again after closing the browser. The choice is now recorded on the refresh family
  (`tokens.RefreshToken.RememberMe`) and replayed verbatim by `Rotate` onto
  `tokens.Claims.RememberMe` (the `ClaimsProvider` cannot change it). Every egauth cookie writer
  uses it: identity login, register and magic link; `mfa.StepUpHandler`, which inherits the choice
  from the interim token; `identity.ChangePasswordWithReissueHandler`, which keeps the current
  session's choice; the `oauth` callback; `authflow.JWTMinter`; the tokens refresh handler; and
  auto-refresh.

### Added

- `tokens.Claims.RememberMe` (JWT claim `remember_me`, omitempty), `tokens.RefreshToken.RememberMe`
  and `issuance.Request.RememberMe`.
- PGX migration `009_add_refresh_token_remember_me.sql` (`remember_me BOOLEAN NOT NULL DEFAULT
  false`). Existing rows keep the previous session-cookie behavior.

### Changed

- `tokens.WithPersistentRefresh`, `tokens.WithPersistentAutoRefresh` and
  `oauth.WithPersistentRefresh` now *force* persistence for everyone. Without them, the family's
  recorded choice decides. `oauth.WithPersistentRefresh` is also recorded on the family, so OAuth
  sessions stay persistent across rotation without the tokens-side options.

## [v0.15.0] — 2026-10-01

### Security

- **Centralized secret material policy (`internal/secretpolicy`).** Replaced fragmented denylists with a unified policy enforcing minimum key lengths, blocking all-zero/repeated-byte patterns, and rejecting known/published key literals and near-copies across `tokens/jwt`, `keystore` (KEK), `oauth` (state keys), `passkey` (ceremony cookie keys), and `authflow` (flow tokens).
- **Fail-closed credential-enrollment assurance.** Introduced `tokens.DenyInterim` and per-family `WithCredentialAssurance` / `WithInsecureNoAssuranceCheck`. `passkey` registration endpoints (default 403 `assurance_required`), `mfa` enroll/confirm (403), and `identity` recovery/email/phone enrollment default to rejecting interim sessions without required assurance.
- **Fail-closed step-up lifecycle.** `mfa.StepUpHandler` now requires `WithSessionStateResolver` to resolve session state; misconfigured handlers fail closed (500 `misconfigured`) rather than echoing unverifiable state (with explicit `WithInsecureEchoSessionState()` opt-out).
- **Cross-module credential eviction on rotation and recovery.** `identity` now executes registered `AccountErasers` on `ResetPassword`, `ChangePassword`, `SetTemporaryPassword`, and `DeleteAccount`. Exported `passkey.Service.AccountEraser()` (and `SingleTenant.AccountEraser`) to delete user passkeys when password or identity changes occur. Added `Store.DeleteVerificationTokensByUser` to purge user tokens upon rotation, and automatically clear recovery channels on password reset.
- **MFA recovery attempt decay and race prevention.** Hardened PGX MFA store against concurrent brute-force races and implemented decay for failed recovery attempts.
- **OTP cooldown survival and dedicated issuance tracking.** Added PGX migration `003_create_otp_issuances.sql` to track issuance timestamps and prevent cooldown circumvention and rate-limit bypass.
- **Refresh token AMR preservation across rotations.** Refresh tokens record proved AMR claims and preserve them across rotations (supported by PGX migration `008_add_refresh_token_amr.sql`). Hardened rollback revocation to prevent reinstating revoked tokens after failed rotation.
- **Passkey capacity and memory bounding.** Challenge store memory is strictly bounded and registration fails closed when capacity is reached. Tightened cookie key and CSRF validation.
- **Argon2 ceiling roundtrip protection.** Added bounds and parameter checks preventing ceiling roundtrip vulnerabilities.

### Changed

- Updated dependencies across core and `adapters/pgx`: `cbor/v2 v2.9.4`, `webauthn v0.18.2`, `compress v1.20.1`, `msgp v1.6.5`, `testcontainers-go`, and related libraries.

## [v0.14.1] — 2026-09-14

### Fixed

- **`make sbom` now installs and runs syft correctly.** The target installed
  `github.com/anchore/syft` (which has no package at the module root) and handed the module path
  to a syft version that scans directories, so SBOM generation failed. It now installs
  `.../cmd/syft` at the pinned version and scans the resolved module directory with
  `--source-name`/`--source-version`. `RELEASING.md` Step 4 documents the same invocation.

### Added

- **`.github/workflows/attest-release.yml`** generates and attests the release SBOMs on
  `release: [published]` (Step 7 Option B), so a published SBOM can be verified with
  `gh attestation verify`.

## [v0.14.0] — 2026-09-14

### Security

- **Second-factor enrollment is no longer reachable with a first-factor credential.**
  `mfa.RegenerateRecoveryCodesHandler` now enforces step-up like its `DisableHandler`
  sibling. Recovery codes are a second factor in their own right — one of them completes
  step-up — so a session that had not presented a factor could previously rotate them and
  then spend one to obtain a fully elevated session, bypassing the second factor and locking
  the legitimate user out of it in the same move. `EnrollHandler` / `ConfirmHandler` are
  deliberately NOT gated: they are how a user who has not enrolled yet establishes the
  factor, so gating them would make first-time enrollment impossible.
- **The native OAuth callback enforces the second factor** via the new `oauth.WithMFAGate`.
  Without it the callback issued a full, renewable pair for an MFA-enrolled account, so
  signing in through a provider bypassed the second factor enforced on every other login
  path. Wired, an enrolled user receives only the interim access token and completes the
  ceremony through `mfa.StepUpHandler`. Opt-in, so existing wiring is unchanged.
- **`tokens.Claims.Interim` and `tokens.WithDenyInterim`** make assurance a property of the
  credential rather than of each handler's policy. `WithRequiredAMR` asks whether a
  credential carries the factor a route wants; `WithDenyInterim` asks whether the credential
  is known to be incomplete, so a route stays safe when a new factor or login path is added.
- **Password reset now evicts recovery channels** (`identity.Store.ClearRecoveryChannels`,
  called from `ResetPassword`). A recovery channel is where the reset-via-recovery flow
  delivers its token, so a channel added by someone else was a way back in — and the
  documented remediation only changed a password the attacker could change again. Clearing
  an account with no channel enrolled stays a no-op.
- **The recovery channel must be independent of the primary email in both directions.**
  `RequestEmailChange` no longer accepts the enrolled recovery address, which previously
  collapsed the two into one mailbox and made `RecoveryChannels.Any()` report a channel that
  was not independent — the predicate applications use to ask "does this account have a
  second way in?".
- **All published example keys are rejected, and a guard keeps it that way.** The HS256
  literal published in the `identity` and `tokens/basic` godoc examples was missing from the
  denylist; the examples now generate a key at run time, the denylist is exported as
  `tokens/jwt.DeniedSecrets` and consulted by the passkey cookie-key and OAuth state-key
  checks, near-copies containing a published marker are refused, and a repository-wide test
  fails when a key literal in an Example or a docs code fence is not denied.
- **Credential-bearing types are redacted on the paths that hand them back.**
  `mfa.Enrollment` (the returned TOTP seed), `*passkey.Service` (the ceremony-cookie key),
  `*authflow.Engine` (the flow-token key), the six `identity` delivery payloads (reset,
  verification and magic-link tokens) and `identity.Identity` (the stored password hash) now
  implement `String`/`GoString`/`LogValue`. Each previously printed its secret in full while
  the type that stores the same secret was carefully redacted. A new guard walks every
  exported type in the module and fails when a credential-shaped field lacks the methods.
- **`tokens` fails closed on an unresolvable tenant.** `RefreshHandler` and `LogoutHandler`
  treated a resolver's empty result as the single-tenant partition, so the lookup missed, the
  logout handler read that as "already gone", and it answered 204 while the rotation family
  stayed live and renewable. Both now answer 401 `unresolved_tenant`, matching
  `WithAuthTenantResolver` and `sessions.WithTenantResolver`.
- **`exp` is required on access tokens.** A signature-valid token with no expiry was
  accepted as valid forever, and mapping its claims dereferenced the absent timestamp — so
  the same input was both a permanent credential and a panic on the verification path.
- **`oauth` binds the flow to the signed state.** The advertised `redirect_uri` is carried in
  the state and reused on exchange rather than re-derived from the callback path; the flow's
  issue time is signed in and enforced server-side, so `WithStateTTL` is no longer a
  client-side-only control; and `WithAllowedHosts` keeps the port when an entry names one,
  instead of admitting any port on the allowed host.
- **SSRF classification is an explicit prefix list** covering the IPv4-embedded IPv6 layouts
  that `To4` does not normalise — IPv4-compatible, IPv4-translated and RFC 6052 NAT64,
  including NAT64-embedded cloud metadata — and the hardened transport now lives in
  `internal/safehttp` so the breach-check client, which had no dial guard and followed up to
  ten redirects, uses it too.
- **Cookie configuration is validated at construction, never per request.**
  `WithCookieDomain`, `WithCookiePath`, `WithRefreshCookiePath` and `WithInsecureCookies` left
  the default `__Host-` names unsatisfiable, and the check ran inside `withDefaults` on the
  request path — so an affected endpoint panicked on every request, including
  unauthenticated ones. The names are now DEMOTED (`__Host-` → `__Secure-` while the cookie
  is still Secure with `Path="/"`, then the bare name), so a domain-scoped deployment gets
  working cookies instead of a fatal configuration, and the configuration is checked once by
  each handler constructor and by `RequireAuth`/`ContextMiddleware`. `webapp.NewWebApp`
  returns the error rather than panicking. `tokens.DefaultCookies` is unchanged.
- **A tag push is now verified.** A tag matched neither CI trigger, so publishing a release ran no
  verification at all — no tests, no scan, no signature check — while the module proxy could already
  be serving the tag. `.github/workflows/release-verify.yml` runs the signed-tag gate on every tag
  push (and on demand against an existing tag) and reports the result; `RELEASING.md` now documents
  the tag ruleset that is the actual publication control, and the required-check set by name.
- **The release-signing tools are pinned** (`gitsign`, `cosign`) with their versions in the Makefile
  alongside the other tool pins, and a guard fails the build if a `go install` line in the release
  documentation uses `@latest`. Those tools run with the maintainer's OIDC identity, which is the
  position that produces the signatures consumers verify.
- **The secure-defaults registry guard covers `webapp` and middleware constructors**
  (`func(http.Handler) http.Handler`), and the matrix's coverage claim now names the scanned
  packages. `tokens.RequireAuth`/`ContextMiddleware` are also recorded as mutating, because with
  `WithAutoRefresh` they rotate the refresh family and rewrite the auth cookies.
- **Missing resource ceilings added:** Argon2 `MaxTime` bounds the iteration count on the
  verify path (the memory half already had a ceiling); `keystore.NewKEK` refuses an all-zero
  or repeated-byte KEK, which would have silently reduced envelope encryption to nothing; and
  `mfa.WithLockoutDuration(0)` now means the permanent lockout its documentation describes
  rather than being rewritten to the 15-minute default.
- **A failed `/auth/refresh` with no refresh cookie no longer clears the access cookie.** That is
  exactly the state an MFA-gated login leaves the client in — an access cookie and deliberately no
  refresh cookie — so an eager client, a retry or a background tab hitting the refresh route first
  destroyed the interim session and the subject could never present the second factor. With no
  refresh cookie there is nothing to rotate or invalidate, so the route now clears nothing; a
  rotation that actually failed still clears both cookies.
- **`passkey` ceremony stores are bounded.** An unauthenticated begin recorded a challenge in
  an uncapped map that was fully rescanned on every insert; the store now reaps from an
  expiry index and refuses a tenant that holds its cap. The credential store indexes
  credential IDs tenant-wide instead of scanning every credential in the tenant on each save
  (flat cost from 1k to 20k credentials, where the scan grew 13x), caps per user and per
  tenant, and registration now consults `Config.AccountGate` like the login ceremonies do.
- **Sign-up no longer leaks account existence through response time.** `Register` keeps its
  cheap uniqueness pre-check (which is what stops an unauthenticated caller spending a full
  Argon2id pass per request on an address they cannot claim) and now spends an equal-cost
  decoy hash on the taken branch, so the two branches are indistinguishable by timing.
  `SECURITY.md` and `identity/doc.go` previously claimed the opposite and would have led an
  operator to keep the oracle while believing it was closed.

### Documentation

- **MFA enforcement is documented as a deployment policy you set, not a library decision.** Every
  point that could require a second factor is off until you turn it on — the password login
  (`identity.WithMFAGate`), the OAuth callback (`oauth.WithMFAGate`) and your own routes
  (`tokens.WithRequiredAMR(tokens.AMRMFA)`). Both "MFA required" and "MFA offered as an optional
  security setting" are supported; mounting the `mfa` handlers alone changes no login outcome, so the
  distinction is worth being explicit about. `SECURITY.md`, `.llms/mfa.md`,
  `.llms/secure-defaults-matrix.md` and `identity/doc.go` now say so, and the full-stack example
  labels its gate as a choice it made rather than a requirement. The one default that stays ON is
  the step-up requirement on `DisableHandler` / `RegenerateRecoveryCodesHandler`, which answers a
  different question: whether a session that has not presented the factor may destroy it.

### Changed

- **`identity.RecoveryChannels` gains `NotBefore` and `Usable(now)`**, and
  `WithRecoveryChannelCooldown` (default off) sets how long a newly enrolled recovery channel must
  exist before it may be used to reset a password. Gate a reset on `Usable` rather than `Any` to
  require that window. The reset-via-recovery flow already enforces it internally.
- **`event.EmailChanged` carries `previous_email` / `new_email`**, and the recovery and phone events
  carry `recovery_channel`. Changing the account email or adding a recovery channel needs only a
  live session, so the address that lost access is often the only party able to notice: a sink can
  now warn it. Keys are documented in the event package, and no credential is ever carried.
- **`Origin` parsing accepts only the canonical `scheme://host[:port]`** on the exported same-origin
  primitive, so userinfo, scheme-relative and path/query/fragment forms are refused. A browser
  request is unaffected.
- **`logs` redaction contract**: the types listed above render their secret fields as
  `REDACTED` under `%v`/`%s`/`%+v`/`%#v` and `slog`. JSON marshalling remains unredacted by
  design, since returning a freshly issued token to its owner is a legitimate use.

### Fixed

- `oauth`'s state cookie payload is now an explicit struct rather than six positional fields;
  cookies minted by the previous format fail closed and the subject restarts the flow.

## [v0.13.0] — 2026-09-13

### Added

- **Exported same-origin / CSRF primitive** (#127): new `origin` package with
  `origin.Allowed`, `origin.NormalizeHosts`, `origin.TrustedSet` and
  `origin.Middleware(...)` (plus `WithTrustedOrigins` / `WithInsecureNoOriginCheck`) so an
  application can gate its **own** cookie-authenticated routes with the exact strict
  same-origin check the built-in handlers apply, instead of hand-rolling a weaker one.
- **Access-token revocation** (#126): `tokens.WithAccessTokenRevocation(checker)`,
  `tokens.AccessTokenRevocationChecker` / `...Func` and `tokens.NewRevocationTracker(bus)`
  let `RequireAuth` / `ContextMiddleware` reject an already-issued access token after a
  logout, password change or account disable, before its `AccessTTL` elapses. The tracker
  consumes the `revocation` bus, so one event can invalidate the refresh family and the
  live access tokens together. Opt-in: no per-request lookup when unset.

### Fixed

- **`WithTrustedOrigins` now normalizes full origins** (#124): every option (`tokens`,
  `identity`, `otp`, `mfa`, `authflow`, `sessions`, `passkey`) accepts both full origins
  (`https://app.example.com`) and bare hosts (`app.example.com`) and normalizes them to the
  bare host before matching. Previously a full-origin entry never matched and the legitimate
  origin was rejected `403 cross_site_blocked`; matching stays exact, so lookalike hosts are
  still rejected.
- **OTP codes are redacted** (#125): `otp.Challenge` and `otp.OTP` implement
  `String`/`GoString`/`LogValue`, so `%v`, `%+v`, `%#v` and `slog` render `Code` / `CodeHash`
  as `REDACTED`. `Challenge.Code` remains available for delivery.

### Changed

- Documentation for every `WithTrustedOrigins` option now states that both full origins and
  bare hosts are accepted; new `.llms/origin.md` and expanded `.llms/tokens.md`,
  `.llms/recipes.md`, `.llms/secure-defaults-matrix.md` and `SECURITY.md` sections cover the
  `origin` primitive and the access-token revocation window.

## [v0.12.0] — 2026-09-10

### Security

- **Signed release tags.** Release tags are now created with a verifiable signature
  (keyless Sigstore/gitsign by default; OpenPGP or SSH supported) and must pass
  `scripts/verify-release-tag.sh` before they are pushed. Tags up to and including
  `v0.11.0`, including all `adapters/pgx` tags, were cut before this control and carry no
  signature: `git verify-tag` rejects them. Treat those tags as unverified and prefer the
  first signed release; see [SECURITY.md](SECURITY.md#verifying-a-release) for consumer
  verification instructions.
- **Release artifact provenance.** SBOM release assets can now be signed/attested so
  consumers can verify them against the same identity as the tag; see
  [RELEASING.md](RELEASING.md) Step 7 for the signing and verification commands.

## [v0.11.0] — 2026-09-09

### Security

- **Passkey login enforces account lifecycle** (#116): a new `passkey.Config.AccountGate`
  (wire `passkey.NewIdentityAccountGate(identityStore)`) refuses login ceremonies for
  accounts administratively disabled with `identity.DisableUser` (which preserves passkey
  enrollment) or soft-deleted — `BeginLogin` refuses up front, `FinishLogin` /
  `FinishDiscoverableLogin` refuse after a valid assertion with 403 `account_disabled` /
  `account_deleted`, and the blocked attempt is audited as an `AccountBlocked` event. The
  fullstack example wires the gate.
- **Published example signing keys denied** (#112): the `tokens/jwt` denylist now also
  rejects two publicly published valid-length signing keys (a godoc example key and a
  docs-published key) so copy-paste deployments fail fast instead of shipping
  attacker-known HMAC secrets; the `webapp` example/tests generate keys with `crypto/rand`.
- **authflow cookies are Secure by default** (#113): the MFA flow cookie and
  `StatefulSessionMinter` session cookie no longer derive `Secure` from `r.TLS` (behind a
  TLS-terminating proxy the attribute was silently dropped, breaking `__Host-` cookies and
  exposing non-prefixed session tokens). `Secure` is always on; an explicit
  `WithInsecureCookies` opt-out serves local HTTP development, cannot drop `Secure` from
  `__Host-` names, and emits a one-shot `InsecureCookieMisuse` event on non-loopback
  plaintext hosts.
- **Host-locked flow and ceremony cookies** (#114): `authflow` defaults to
  `__Host-auth_flow_token` and `passkey` to `__Host-passkey_ceremony`, structurally
  defeating sibling-subdomain cookie-tossing of the HMAC-sealed flow/ceremony state;
  attribute misconfigurations fail construction (`ValidateHandlerConfig` /
  engine validation) and plain names remain an explicit opt-out.
- **Default CSRF origin check on authflow step-up** (#115): `authflow.StepUpHandler` now
  applies the library-wide origin check (403 `cross_site_blocked` for cross-origin
  requests), with the same `WithTrustedOrigins` / `WithInsecureNoOriginCheck` options and
  semantics as identity/tokens/mfa — it was the only state-changing POST without one.
- **SSRF guard covers the static OIDC path** (#117): operator-configured OIDC
  discovery/JWKS fetches default to the SSRF-safe HTTP client (dial-time
  internal-address guard, DNS-rebinding-proof, redirects never followed) and discovered
  endpoints (`userinfo_endpoint` et al.) are validated before use; a plain client only
  behind the explicit `AllowInsecureURLs` dev opt-in.
- **OAuth state signing key minimum length** (#118): `WithStateSigningKey` enforces
  `MinStateSigningKeyLength` (32 bytes) — shorter keys now fail handler construction
  instead of producing offline-brute-forceable state cookies.
- **Uncacheable auth responses** (#119): every token/session-cookie response (login,
  register, refresh, logout, OAuth callback, MFA/OTP/passkey/authflow handlers, and the
  auto-refresh middleware — including its GETs) sends `Cache-Control: no-store` /
  `Pragma: no-cache`, so shared caches cannot retain live token material.
- **Step-up requires an account-lifecycle validator** (#120): constructing an authflow
  engine with a `MFAGate` but no `AccountValidator` is now a construction error, and
  `ProcessStepUp` fails closed without one — an account disabled after the challenge can
  no longer complete step-up and mint credentials.
- **TrustedOrigins format normalized in webapp** (#121): `webapp.Config.TrustedOrigins`
  now accepts both full origins (`https://app.example.com`) and bare hosts
  (`app.example.com`) — the previously documented format silently never matched and
  403'd the legit front-end, tempting operators into disabling the origin check; invalid
  entries fail construction.

### Internal

- CI: every job is capped with `timeout-minutes` so a hung job cannot burn the default
  360-minute runner budget; pgx testcontainers postgres readiness timeout raised to 60s
  (eliminates load-related `TestPgxStore_Contract` flakiness); docs-pages workflow moved
  to per-job least-privilege permissions with a checksum-verified Hugo install (#122).

## [v0.10.0] — 2026-09-08

### Added

- **Unified authentication state machine** (#71): a single state machine governs the
  account lifecycle across login, lockout, disablement, and recovery paths.
- **Unified cross-module revocation bus** (#72): revocation events fan out to all
  stores (tokens, sessions, MFA factors) through one in-process bus.

### Security

- **Published example keys rejected** (#104, #105): `tokens/jwt` and `passkey`
  refuse attacker-known keys published in examples/docs (exact-match denylist,
  all-zero cookie-key guard); the fullstack example generates keys with
  `crypto/rand` and the docs use `os.Getenv` patterns.
- **Uniform login responses by default** (#106): locked and disabled accounts
  answer 401 `invalid_credentials` like unknown identifiers, closing the
  429-vs-401 enumeration oracle; deployments wanting verbose lockout feedback
  opt in with `identity.WithVerboseLockoutStatus`.
- **MFA step-up preserves must-change** (#107): `mfa.StepUpHandler` propagates
  `MustChangePassword` from the interim token's verified claims by default;
  `WithMustChangeResolver` remains an explicit override.
- **No tokens minted for disabled accounts** (#108): `RequestMagicLink`,
  `RequestPasswordReset`, `RequestPasswordResetViaRecovery`, and
  `RequestEmailVerification` return empty results for disabled accounts
  (decoy-timed), with matching store-level `disabled_at IS NULL` guards.
- **Hardened OAuth state cookie** (#109): a state signing key is now required
  (startup `ValidateHandlerConfig`, fail-closed handlers), and the default state
  cookie is `__Host-`-prefixed with Secure/`Path=/`/no-Domain enforced.
- **Spoof-proof redirect scheme** (#110): `X-Forwarded-Proto` is never trusted;
  the Host-derived `redirect_uri` fallback is dev-only and emits a
  `oauth.redirect_fallback_misuse` warning event when used.
- **`adapters/otel` covered by govulncheck** (#111).

### Dependencies

- Updated `golang.org/x/crypto`, `golang.org/x/net`, `golang.org/x/text`,
  `jackc/pgx/v5`, and related modules.

## [v0.9.0] — 2026-09-06

### Security & Hardening

- **Comprehensive Security Audit Hardening** (Issues #60–#65, #89–#102):
  - **Tokens & Keystore** (SEC-TOK): Retained revoked token families with `RevokedAt` timestamp for auditability while rejecting replayed tokens with `ErrTokenFamilyRevoked`. Added `HistoricalKeyStore` with soft-retire and retention options to prevent premature hard deletion of expired signing keys. Enforced atomic refresh rotation to prevent token burning on provider errors. Enforced explicit API key principal types (`user`, `service`, `system`, `pat`).
  - **Identity & Passwords** (SEC-ID): Fully sanitized PII on account deletion (`DeleteUser`), redacting/clearing `Phone` and `RecoveryEmail` for GDPR compliance. Integrated offline breach detection in `policy.NewDefaultPolicy()` to reject compromised dictionary passwords. Added uniform timing / decoy token generation on non-existent account reset requests.
  - **Sessions & WebApp** (SEC-SES): Made `RevokeSession` idempotent and emitted audit logout events. Added panic observation handlers to `janitor.Janitor` and clamped non-positive intervals to safe defaults. Sanitized `CookieDomain` configuration in `webapp.NewWebApp`.
  - **MFA, OTP & Passkey** (SEC-MFA, SEC-PSK, SEC-OTP): Added `EnrollmentConfirmer` for atomic TOTP confirmation and recovery code persistence. Added `RecoveryAttemptStore` to isolate recovery code lockout from TOTP attempt exhaustion. Allowed backup recovery codes in `StepUpHandler`. Bound tenant context via AAD in KEK encryption for TOTP secrets. Enforced cooldown on OTP reissue and synchronized challenge generation prior to returning HTTP 204. Automatically revoked cloned passkey credentials upon signature counter regression. Bound ceremony cookies to tenant ID.
  - **OAuth & OIDC** (SEC-OAU): Bound tenant ID and provider name via AAD in KEK encryption for client secrets. Added HMAC-SHA256 integrity protection to OAuth state cookies. Implemented bounded capacity and LRU eviction in pgx `providerCache`.
  - **Global & Multi-Tenancy** (SEC-GLO): Synchronized tenant context propagation between `tokens.ContextMiddleware` and OTP handlers. Introduced `StopContext` and `WithStopTimeout` for bounded janitor shutdown.

### Added

- **Forced-password-change for temporary credentials** (M7). Lets an admin provision a credential
  that requires the user to choose a new password at next login, without ever locking the user out:

  - `identity.AdminCreateUser(ctx, tenantID, email, tempPwd)` creates an account with a temporary
    password, and `identity.SetTemporaryPassword(ctx, tenantID, userID, tempPwd)` replaces an
    existing credential with one — both flag the identity so the user must set their own password
    before the app is usable.

  egauth deliberately does **not** offer periodic, age-based password rotation: fixed-interval
  expiry is discouraged by NIST SP 800-63B.

  At next login, when a credential is flagged, `LoginHandler` / `MagicLinkLoginHandler` issue a
  full, **renewable** pair whose access token carries `tokens.Claims.MustChangePassword=true` (JSON
  claim `must_change_password`). The flag is recorded on the refresh-token family and `Rotate`
  replays it onto every silent refresh (overriding the `ClaimsProvider`), so the renewed token is
  flagged iff the family was — a silent refresh cannot drop the flag and a user cannot escape the
  gate by waiting for the access token to expire. To force a change on a user's existing sessions,
  an admin revokes their token families (`SetTemporaryPassword` does this via its erasers).

  `tokens.WithPasswordChangeGate[C](resetURL)` enforces the gate generically in the `RequireAuth`
  middleware: after successful token verification, if `Claims.MustChangePassword` is true, the
  wrapped handler is bypassed and the request is redirected `303` to `resetURL` (or `403
  password_change_required` if `resetURL` is empty). The change-password and logout routes must
  be excluded from this middleware.

  On a successful `ChangePassword` / `ResetPassword`, `UpdateIdentityPassword` atomically stamps
  `PasswordChangedAt` and clears the flag; `ChangePasswordWithReissueHandler` re-issues a full
  access+refresh pair so the user is immediately authenticated.

  New `identity.Store` method: `UpdateIdentityPassword(ctx, tenantID, userID, passwordHash,
  changedAt time.Time, mustChange bool)` (stamps timestamp and flag in one atomic write). External
  store implementers must add this method; run `identity/storetest` to verify conformance.

  New `tokens.RefreshToken.MustChangePassword` field records the gate on the rotation family; the
  `tokens.Store` (`SaveRefreshToken` / `FindRefreshToken`) must persist and return it. External
  token-store implementers must carry this field; run `tokens/storetest` to verify conformance.

  New pgx migrations: `adapters/pgx/identity` migration `008_add_password_change_columns.sql` adds
  `password_changed_at` (nullable, informational "last changed" audit metadata — drives no behavior)
  and `must_change_password` (boolean, default false) to the `identities` table;
  `adapters/pgx/tokens` migration `005_add_refresh_token_must_change_password.sql` adds
  `must_change_password` (boolean, default false) to the `tokens` table so the gate survives refresh.

  Zero behavior change unless a credential is explicitly flagged via admin provisioning.

### Fixed

- **Cookie configuration no longer panics at request time** (`tokens`, `identity`, `oauth`, `mfa`,
  `webapp`). `tokens.Cookies.withDefaults` panicked whenever a `__Host-` cookie name was paired with
  a `Domain`, a `Path != "/"` or `Insecure`, and it ran on the request path — including inside the
  pure read helpers `Cookies.Access` / `Cookies.Refresh`. Consequences: `webapp.Config.CookieDomain`
  broke every cookie-writing endpoint while `NewWebApp` reported no error; `WithCookieDomain`,
  `WithCookiePath`, `WithRefreshCookiePath` and `WithInsecureCookies` each produced an unusable
  handler; and `tokens.RequireAuth` with domain-scoped cookies panicked on EVERY request to a
  protected route, even an unauthenticated `GET` carrying no cookie at all.

  Those options are now self-consistent: they DEMOTE a cookie name that still carries the `__Host-`
  prefix to `__Secure-` (while the cookie stays `Secure` with `Path="/"`) or to its bare form,
  because setting a `Domain`, a path scope or `Insecure` is already an opt-out of host-lock
  semantics. New demoting derivations on `tokens.Cookies` — `WithDomain`, `WithPath`,
  `WithRefreshPath`, `WithInsecure` — plus `MustValidate`, expose the same behavior for hand-built
  values. `Validate` additionally rejects a `__Secure-` name on a non-`Secure` cookie.

  Validation moved to CONSTRUCTION: `tokens`/`identity`/`oauth`/`mfa` handler constructors and
  `tokens.RequireAuth` / `tokens.ContextMiddleware` call `MustValidate` (a startup panic on a
  genuinely invalid hand-built value), and `webapp.NewWebApp` returns it as an error. `DefaultCookies`
  is unchanged — `__Host-` remains the default.

### Security / disclosure (v1.0.0)

- **Audit-status disclosure.** egauth's security review to date is an AI-driven audit only; it
  has not had an independent third-party human security audit, and that risk is accepted for
  v1.0 — pin a reviewed commit, commission your own audit, or wait if that trade-off is
  unacceptable. "AI-audited" is **not** a synonym for "audited". The full review scope (what was
  reviewed and how, what was not, the accepted trade-offs) and the cautious-user escape hatch
  live in the new [`AUDIT.md`](AUDIT.md) ledger. The canonical sentence above is reused verbatim
  across the README, root package godoc (`doc.go`), `llms.txt`, and `SECURITY.md`, and its
  presence on those surfaces is enforced by a build-failing test (`disclosure_test.go`).
  Post-v1, any security-relevant change re-discloses its review status here (see AUDIT.md's
  re-disclosure policy). (#19)

## [0.7.0] - 2026-07-21

Security-hardening batch: CSRF coverage is completed across the state-changing handler families,
audit coverage is broadened to the OAuth and admin paths, and a set of concurrency/correctness
bugs are fixed.

### BREAKING

- **tokens/jwt (PAT subject):** `IssueAPIKey` for `KeyTypePAT` now pins the token's `Claims.Subject`
  to `createdBy`. A caller-supplied `Subject` naming a different user is rejected with the new
  `ErrPATSubjectMismatch` (previously it was honored verbatim). This guarantees a PAT is severed by
  `DisableUser` → `RevokeAllAPIKeysForUser`, which is scoped by `CreatedBy`. Leave `Subject` unset to
  default it.

### Added

- New audit events on previously SIEM-dark paths: OAuth login (`login.succeeded` /
  `login.failed{account_disabled}` with `method=oauth`), JIT provisioning
  (`user.registered{oauth_provision}`), and admin credential operations
  (`password.changed{admin_temporary_password}`, `user.registered{admin_created}`), mirroring the
  password path.
- New `event.Type` values: `mfa.verified`, `mfa.unlocked`, `credential.added`, `credential.removed`.
- CI coverage for the `adapters/otel` module (`go vet` + `go test -race`).

### Changed

- **CSRF secure-by-default documentation.** `tokens.WithTrustedOrigins` and `mfa.WithTrustedOrigins`
  are documented as *wideners* of an on-by-default strict same-origin check; disabling requires the
  explicit `WithInsecureNoOriginCheck` opt-out. `SECURITY.md` updated to match.

### Fixed

- **identity (CSRF gap):** `VerifyEmailHandler` and `RequestEmailVerificationHandler` now enforce the
  strict same-origin check their siblings apply; a cross-origin POST is rejected with `403
  cross_site_blocked` (previously processed).
- **internal/httputil:** an opaque `"null"` `Origin` is treated as untrusted rather than falling back
  to the weaker, more-spoofable `Referer`.
- **tokens/jwt (key cache):** an `Invalidate`/`InvalidateAll` racing an in-flight cache fill is no
  longer lost; the stale pre-rotation keyset is dropped instead of being re-cached for a full TTL.
- **oauth:** `DynamicBeginHandler` / `DynamicCallbackHandler` no longer mutate the shared
  closure-captured `opts` slice, so concurrent requests for different tenants can no longer alias one
  another's resolver.
- **mfa:** `NewService` rejects a sub-second `WithPeriod` at construction (previously a divide-by-zero
  panic on first use); `ConfirmTOTP` resets the failed-attempt budget on success so failed
  confirmations are not carried into the user's first-login budget.
- **passkey:** a per-handler `WithCookieKey` override shorter than `MinCookieKeyLength` now fails
  closed with `500 server_misconfigured`.
- **event:** a panicking `Sink` is contained (and logged) so a misbehaving audit sink cannot change a
  handler's client-visible behavior; `MultiSink` continues its fan-out past a panicking member.
- **adapters/pgx:** `AddIdentity` gates the insert on a live, same-tenant user (`ErrUserNotFound`
  otherwise), matching the memory store and closing a cross-tenant / soft-deleted linkage hole.
- **adapters/pgx (keystore):** `CreateTenant` is now atomic per tenant. Its check-then-insert ran
  unserialized, so concurrent calls for the same new tenant (with distinct key ids) could all win
  and insert multiple active signing keys; it now runs inside a transaction guarded by a per-tenant
  `pg_advisory_xact_lock`, so exactly one call wins and the rest get `ErrTenantExists`.

## [0.3.0] - 2026-06-06

Public-release hardening: secure-by-default behavior changes, a PostgreSQL storage-adapter
module split, plus documentation/naming/packaging cleanup and pre-1.0 API-stability changes,
in preparation for an open public release. Under v0.x SemVer the breaking changes below are a
minor bump. The pre-hardening tags `v0.1.0`–`v0.2.1` are retracted in `go.mod`.

### BREAKING

- **passkey (secure-by-default):** `passkey.NewService` now fails fast on insecure
  configuration. WebAuthn user verification is **required by default** (set
  `Config.UserVerification` explicitly to opt out); a `ChallengeStore` is **required**
  (`Config.ChallengeStore`) unless `Config.InsecureNoChallengeStore` is set; and the HMAC
  cookie key is supplied and validated at construction (`Config.CookieKey`, min length
  `MinCookieKeyLength`). New sentinels `ErrCookieKeyMissing` and `ErrChallengeStoreMissing`.
  Existing callers must add `CookieKey` + `ChallengeStore` (or the explicit opt-outs).
- **mfa (secure-by-default):** the second factor is now attempt-limited. `VerifyTOTP` and the
  recovery-code path reserve a slot via the new `mfa.Store.IncrementTOTPAttempts` atomically
  *before* the constant-time compare and lock the factor after `DefaultMaxAttempts` (5) failures
  (`ErrTooManyAttempts`, HTTP 429); a successful verification resets the counter. Limiting is ON
  by default — tune it with `mfa.WithMaxAttempts` or disable it explicitly with
  `mfa.WithNoAttemptLimit`. Adds `failed_attempts` to `mfa_totp` (pgx migration
  `002_add_totp_failed_attempts.sql`). External `mfa.Store` implementers must add
  `IncrementTOTPAttempts` and reset `failed_attempts` on a successful `MarkTOTPUsed` /
  `ConsumeRecoveryCode`.
- **tokens/jwt:** `jwt.VerifyRefreshToken` and `jwt.VerifyAPIKey` now take a `tenantID string`
  parameter (after `ctx`) so multi-tenant callers can verify tokens saved under a real tenant —
  the lookup was previously hard-wired to the empty tenant and reported not-found for any token
  saved under a real one. Single-tenant callers pass `""` (or use the `SingleTenant` facade,
  whose signature is unchanged).
- **pgx storage moved to a nested module:** the PostgreSQL stores + migration runner now live in
  the separate module `github.com/JLugagne/egauth/adapters/pgx` (packages `adapters/pgx/identity`,
  `adapters/pgx/tokens`, …) instead of `egauth/<domain>/pgx`. Core consumers no longer pull the
  `pgx` driver or the testcontainers/Docker dependency chain. Update imports to
  `github.com/JLugagne/egauth/adapters/pgx/<domain>` and add
  `go get github.com/JLugagne/egauth/adapters/pgx`. The `Store` interfaces and the exported
  `*storetest` conformance suites stay in core as the documented backend-extension seam.

### Added

- `tokens/basic`: a non-generic convenience layer over the generic token API, specialized to
  no-custom-claims, so the common login/refresh/protect path can be wired without writing
  `[struct{}]`. The generic `tokens` / `tokens/jwt` API is unchanged and remains the path for
  custom claims.
- Four OAuth providers since v0.2.0 — **Amazon Cognito, Discord, GitLab, and Keycloak** —
  bringing `oauth/providers` to **12** (Apple, Auth0, Cognito, Discord, Facebook, GitHub, GitLab,
  Google, Keycloak, LinkedIn, Microsoft, Okta).
- This `CHANGELOG.md`, backfilled from git history.

### Changed

- Documentation, naming, and packaging consistency improvements across the repository
  (module/name consistency, README, package docs, pinned CI linter, relaxed `go` directive).
- Documented that `identity.Store` / `tokens.Store` are cohesive, pre-1.0-evolving persistence
  contracts (new methods may be added in minor releases); they are intentionally not split into
  optional capability interfaces.

### Fixed

- Documentation drift and packaging rough edges surfaced during the public-release audit
  (non-compiling package example, duplicated doc comments, dangling references, stale provider
  list, tracked coverage artifact).

## [0.2.1] - 2026-06-04

### Changed

- Synchronized the `oauth/providers` documentation with the actual code and
  added a CI check that validates the provider docs to prevent future drift.

## [0.2.0] - 2026-06-04

### Added

- Extracted the OAuth providers into a dedicated `oauth/providers` package and
  added support for 8 identity providers.

### Changed

- OAuth provider documentation kept in sync with the code and checked in CI.

## [0.1.0] - 2026-06-03

Initial public release.

### Added

- Composable, multi-tenant authentication library with an explicit, mandatory
  `tenantID` argument across stores.
- OAuth/OIDC support, including a `ProviderStore` and dynamic handlers for
  multi-tenant provider configuration.
- Configurable Argon2 cost parameters with `NeedsRehash` for transparent
  rehash-on-login.
- Session management with an absolute maximum lifetime and a
  revoke-all-sessions-for-user capability.
- Independent recovery channel and a phone/SMS verification flow.
- Context-cancellation support on expensive code paths.
- Store `Ping` health-check seam.
- Comprehensive developer manual and documentation, including a quickstart,
  runnable examples, and package-level docs, with a CI doc-symbol check to
  guard the docs against API drift.
- MIT License, `CONTRIBUTING.md`, a Makefile, a GitHub Actions
  security/testing pipeline, and a GitHub Pages workflow for the Hugo docs.

### Changed

- HS256 JWT signing keys are redacted in log and print output.

### Security

- Enforced WebAuthn user verification (SEC-01).
- SSRF-hardened server-side OIDC fetches (SEC-02).
- Verified `iss` and `aud` on the access-token path (SEC-03).
- Reject malformed Argon2 PHC parameters instead of panicking (SEC-04).
- Single-use passkey challenge consumption to block login replay (SEC-05).
- Required HTTPS and bound JWKS to the issuer via OIDC discovery.
- Bounded the JWKS key count and RSA modulus/exponent size (SEC-11).
- Bound the OAuth state cookie to the provider and tenant (SEC-12).
- Capped the passkey `Finish` ceremony request-body size (DOS-01).
- Memory session store: O(1) hash lookup and eviction of expired sessions to
  prevent unbounded growth (DoS hardening).
- Deferred OIDC configuration errors instead of panicking per request.
- Completed and documented a panic/DoS sweep (3 confirmed issues fixed,
  4 refuted).
