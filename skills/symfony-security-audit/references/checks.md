# Checks reference

Detailed procedure for each audit area. Each check has an ID (used in the report), how to verify it, what good looks like, and its OWASP mapping (Top 10:2025 as `A0x`, API Security Top 10:2023 as `APIx`). Commands assume the project root as working directory; prefer `rg` when available, fall back to `grep -rn`. Adapt paths (`src/Controller`, `src/Dto`…) to the project's layout.

## Contents

- [A. Input](#a-input)
- [B. Rate limiting](#b-rate-limiting)
- [C. Client IP and proxies](#c-client-ip-and-proxies)
- [D. Enumeration](#d-enumeration)
- [E. Authentication](#e-authentication)
- [F. Challenges on critical endpoints](#f-challenges-on-critical-endpoints)
- [G. Observability](#g-observability)
- [H. Supply chain](#h-supply-chain)
- [I. Configuration hygiene](#i-configuration-hygiene)
- [J. Outside the codebase](#j-outside-the-codebase)

---

## A. Input

**A1. Request data goes through validated DTOs or forms** · A05, A06
- List routes: `php bin/console debug:router` (or `rg -l "#\[Route" src/`).
- Raw input reads: `rg -n "\\\$request->(request|query)->(get|all)\(|\\\$request->getContent\(\)|json_decode\(" src/`.
- Good: `#[MapRequestPayload]`, `#[MapQueryString]`, Symfony Forms, or API Platform resources with constraints. Raw reads are fine for trivial typed values (`getInt()`, `getBoolean()`), not for structured payloads.

**A2. Pagination is bounded** · API4
- `rg -n "limit|perPage|per_page|pageSize|itemsPerPage|offset|setMaxResults|setFirstResult" src/`.
- Good: a max page size (`Range(max: …)`, `min()` in code, API Platform `pagination_maximum_items_per_page`) **and** a cap on deep pagination (max offset / page / result window).
- FAIL (P2) if a client-controlled value reaches `setMaxResults()` / `LIMIT` with no upper bound.

**A3. Sort and filter fields are allow-listed** · A05
- `rg -n "orderBy\(|addOrderBy\(|ORDER BY" src/` and trace where the field and direction come from.
- FAIL (P1) if a request value is concatenated into DQL/SQL. Good: `Assert\Choice`, a `match`/map from public names to fields, API Platform `OrderFilter` with explicit properties.

**A4. No raw SQL built from input** · A05
- `rg -n "createQuery\(|createNativeQuery\(|executeQuery\(|executeStatement\(|->query\(|prepare\(" src/`; check each for interpolation (`"...$var..."`, `'...'.$var`, `sprintf`).
- Good: bound parameters / QueryBuilder with `setParameter()`.

**A5. Collections and strings have limits** · API4
- In input DTOs, check arrays have `Count(max:)` and free-text strings have `Length(max:)`. WARN (P2) when missing on public endpoints.

**A6. No mass assignment, no over-exposed fields** · A01, API3
- Writes: look for request payloads mapped directly onto Doctrine entities: `#[MapRequestPayload]` with an entity type, `$serializer->deserialize(..., Entity::class, ..., [AbstractNormalizer::OBJECT_TO_POPULATE => ...])`, forms built on entities exposing every field, API Platform resources without `denormalizationContext` groups.
- Check whether sensitive properties can be written that way: `roles`, `isAdmin`, `isVerified`, `owner`/`user`, `price`, `status`, `balance`, `password`, `email` (without re-verification).
- FAIL (P1) if a privilege or ownership field is writable by the client. Good: dedicated input DTOs, or serializer `groups` / `#[Ignore]` / API Platform `denormalizationContext`.
- Reads: entities serialized directly (`$this->json($entity)`, `$serializer->serialize($user, 'json')`) without groups. WARN (P2) if sensitive fields can leak (`password`, `roles`, `email` of other users, tokens, internal notes).

**A7. Uploads are safe** · A05, A06
- `rg -n "UploadedFile|MapUploadedFile|FileType::class|->move\(" src/`.
- Good: `Assert\File` with `maxSize` + `mimeTypes` (and `Assert\Image`); name from `guessExtension()` or a generated name, never `getClientOriginalName()`; storage outside `public/` or on object storage; images re-encoded.
- FAIL (P1) if files go into `public/` with a client-provided name or extension.

**A8. Rich HTML is sanitised** · A05
- `rg -n "\|raw|html_sanitize|sanitize_html|HtmlSanitizer|strip_tags" templates/ src/`.
- FAIL (P1) if user-provided content is rendered with `|raw` without sanitisation. Good: `symfony/html-sanitizer`.

**A9. Body size is limited** · API4
- `client_max_body_size` (Nginx), `request_body max_size` (Caddy), `LimitRequestBody` (Apache) in repo infra files; `post_max_size` / `upload_max_filesize` in `php.ini` files. `UNKNOWN` if not in the repo.

**A10. SSRF: user-provided URLs are fetched safely** · A01, API7
- Find outgoing requests: `rg -n "HttpClientInterface|->request\(|file_get_contents\(|curl_init|fopen\(['\"]https?|Guzzle" src/`.
- For each, trace whether the URL (or host) can come from the user: link previews, "import from URL", avatar URL, user-configured webhooks, OAuth/OIDC discovery URLs, PDF/headless-browser rendering of user HTML.
- Good: `NoPrivateNetworkHttpClient` around the client used for those URLs, scheme restricted (`Assert\Url(protocols: ['https'])`), timeouts and `max_redirects`, raw response not returned to the user.
- FAIL (P1) if a user-controlled URL is fetched with a plain client / `file_get_contents()`. WARN (P2) if protected but the raw response is returned, or no timeouts.
- Headless browsers / PDF generators (`knplabs/knp-snappy`, `spatie/browsershot`, Gotenberg, Chrome-based): WARN if they render user-controlled HTML with network access.

**A11. Dangerous functions** · A05, A08, A04
- `rg -n "unserialize\(" src/` → FAIL (P1) if the input can come from a request, cookie, cache shared with users, or external API. Good: JSON, or `allowed_classes => false` at minimum.
- `rg -n "createTemplate\(" src/` → FAIL (P1) if the template source comes from users (server-side template injection). Admin-editable templates: WARN, recommend the Twig sandbox.
- `rg -n "exec\(|shell_exec\(|system\(|passthru\(|proc_open\(|popen\(|fromShellCommandline\(|`" src/` → FAIL (P1) if user input reaches a shell string. Good: `new Process([...args])` with an argument array.
- `rg -n "\brand\(|mt_rand\(|uniqid\(|lcg_value\(|str_shuffle\(|md5\(.*time\(" src/` → WARN (P2) when used for tokens, codes, passwords or IDs. Good: `random_bytes()`, `random_int()`, `ByteString::fromRandom()`, `Uuid`.
- `rg -n "verify_peer|verify_host" config/ src/` → FAIL (P2) if set to `false` outside tests.
- `rg -n "extract\(\\\$_|eval\(|assert\(\\\$|include\(\\\$|require\(\\\$" src/` → review each.

---

## B. Rate limiting

**B1. Component installed** · API4
- `composer show symfony/rate-limiter`. Missing → FAIL for the area (unless the user confirms limits at another layer).

**B2. Limiters configured** · API4
- `php bin/console debug:config framework rate_limiter`. Expected: a global API limit (if there's an API) and dedicated tighter limits for sensitive endpoints.

**B3. Sensitive endpoints are limited** · API4, API6, A07
- `php bin/console debug:router | rg -i "regist|signup|sign-up|login|password|reset|forgot|email|contact|report|invite|verify|2fa|otp|token|code"`.
- For each, check the controller injects a limiter (`RateLimiterFactory`, `RateLimiterFactoryInterface`, `#[Target(...)]`) and consumes it, or a listener covers the path.
- Injection style: on Symfony 8.1+, a limiter (or any named autowiring alias, e.g. cache pools such as `CacheItemPoolInterface $cacheRateLimiter`) injected only by argument name (`RateLimiterFactoryInterface $registerLimiter` without `#[Target]`) is deprecated and removed in 9.0 → P3, suggest `#[Target('register')]` (short name since 7.4, `#[Target('register.limiter')]` before). On Symfony 7.3+, `RateLimiterFactory` type-hints are deprecated in favour of `RateLimiterFactoryInterface` → P3.
- FAIL (P1) for registration, password reset, OTP/2FA verification without a limit.

**B4. Login throttling** · A07
- `php bin/console debug:config security` → `login_throttling` on each firewall with a password login (form, JSON, custom). FAIL (P1) if missing with no equivalent.

**B5. Storage shared across servers** · API4
- `php bin/console debug:config framework cache` → `cache.rate_limiter` adapter (it inherits from `cache.app`), and any `cache_pool` / `lock_factory` on limiters; `php bin/console debug:config framework lock` → lock store (default `flock` is local).
- WARN (P2) if the pool or the lock store is filesystem/APCu/flock **and** signs of multiple app servers (K8s manifests with replicas, several web nodes, load balancer config). PASS with a note if single-server.

**B6. Proper 429 responses** · API4
- `rg -n "TooManyRequestsHttpException|RateLimitExceededException|ensureAccepted|429|Retry-After|X-RateLimit" src/`.
- WARN (P3) if limits return 403/400 or no `Retry-After`.

**B7. Escalation for repeat offenders** · API4
- A penalty limiter or ban logic (`ban`, `penalty`, `strike` near limiter code). Missing → P3.

**B8. Limits applied before authentication** · API4, A07
- If limiting is in a `kernel.request` listener: `php bin/console debug:event-dispatcher kernel.request` → priority above the firewall (`8`). WARN (P2) if unauthenticated requests aren't limited.

---

## C. Client IP and proxies

**C1. `trusted_proxies` configured correctly** · A01, A02
- `php bin/console debug:config framework` → `trusted_proxies`, `trusted_headers`; `rg -n "setTrustedProxies|TRUSTED_PROXIES" public/ config/ src/ .env*`.
- FAIL (P1) if `0.0.0.0/0`, `::/0` or `REMOTE_ADDR` **while the app is directly reachable**: anyone can spoof `X-Forwarded-For` and bypass IP-based limits and allow-lists. Acceptable when the app is only reachable through the proxy; `UNKNOWN` if you can't tell (explain the risk).
- WARN (P2) if behind a proxy (Docker/K8s/CDN signs) and not set: every client shares the proxy's IP and one rate limit bucket.

**C2. IP-based access rules** · A01
- `rg -n "ips:|getClientIp\(\)|REMOTE_ADDR" config/packages/security.yaml src/` → depend on C1. Mention in C1's finding if C1 fails.

---

## D. Enumeration

**D1. Login doesn't reveal whether an account exists** · A07, API2
- `php bin/console debug:config security` → `expose_security_errors` should be `none` (default; Symfony 7.3+). Before 7.3: `hide_user_not_found` must not be `false`. `all` → FAIL (P2).
- Custom authenticators: `rg -n "UserNotFoundException|CustomUserMessageAuthenticationException|BadCredentialsException" src/Security` → messages must be identical for "unknown user" and "wrong password".
- FAIL (P2) if the messages differ.

**D2. Password reset and registration don't reveal accounts** · A07, API2
- Find the reset and registration handlers (see B3). Check the response (message, status code, redirect) is the same whether the email exists or not.
- Registration: "email already used" (`UniqueEntity` message on `email` displayed to the client) → WARN (P2); suggest the "check your inbox" pattern.
- `symfonycasts/reset-password-bundle` used with its defaults → PASS for reset.
- Response time differences between the two branches are covered by D8.

**D3. Public identifiers are not sequential** · API1, A01
- Entities exposed by ID in routes (`/{id}`) or API resources: `rg -n "GeneratedValue|#\[ORM\\\\Id\]" src/Entity` and compare with routes from `debug:router`.
- Auto-increment IDs in public URLs for user-owned resources → WARN (P3), P2 if combined with a weak ownership check (see I9). Good: `Ulid` (recommended: native in `symfony/uid`, Doctrine `ulid` type, short and sortable), `Uuid` v7, or a separate public identifier.

**D4. Forbidden resources answer 404** · A01
- For user-owned resources, check denials return 404 (`#[IsGranted(..., statusCode: 404)]`, `throw $this->createNotFoundException()`) rather than 403. Missing → P3.

**D5. No source maps in production** · A02
- Encore: `webpack.config.js` → `enableSourceMaps(!Encore.isProduction())` (FAIL P2 if `enableSourceMaps(true)`). Vite: `vite.config.*` → `build.sourcemap` not `true` for prod. Other bundlers: equivalent setting.
- Committed/built assets: `git ls-files | rg "\.map$"` and `ls public/build public/assets 2>/dev/null | rg "\.map$"`.
- `N/A` without a front-end build. AssetMapper doesn't generate source maps for your code; vendor files may reference some, which is low risk (P3 at most).

**D6. API documentation and introspection exposed on purpose** · API9, A02
- API Platform: `php bin/console debug:config api_platform` → `enable_docs`, `enable_swagger_ui`, `graphql.introspection`, `graphql.graphiql`. NelmioApiDocBundle: routes `/api/doc*` in `debug:router --env=prod`.
- If the API is only consumed by the project's own front-end and docs/introspection are public in prod → WARN (P3). If the API is public, PASS.

**D7. No stale or debug routes in production** · API9, A02
- `php bin/console debug:router --env=prod` → look for `test`, `debug`, `dev`, `tmp`, `old`, `v1` alongside `v2`, `phpinfo`, `_profiler`, `_wdt`, `_error` (the latter should not be in prod).
- WARN (P2) for each suspicious route; FAIL (P1) for debug/profiler routes in prod.

**D8. No timing leaks** · A07, API2, A04
Even with identical messages, response time can reveal whether an account exists or how much of a secret was right. Look for code paths where the expensive work only happens in one branch:
- **Login without dummy hash**: custom authenticators / user checkers that return or throw early when the user isn't found, and only call `isPasswordValid()` / `verify()` / `password_verify()` when it is. `rg -n "isPasswordValid|password_verify|->verify\(" src/Security src/Controller` and read the branch above. Early exit without hashing a dummy value → WARN (P2). Symfony's built-in authenticators (`form_login`, `json_login`…) hash the password for unknown users since Symfony 8.2 → PASS on 8.2+; on older versions, WARN (P3) and suggest upgrading or a dummy hash.
- **Synchronous emails in only one branch** (registration, password reset, email change): `MailerInterface::send()` called only when the account exists, and `SendEmailMessage` not routed to an async transport in `config/packages/messenger.yaml` → WARN (P3).
- **Non constant-time comparison of secrets**: `rg -n "(token|secret|signature|hash|code|otp|apiKey|api_key)\w*\s*(!==?|===?)\s*\\\$|\\\$\w*(token|secret|signature|hash|code|otp)\w*\s*(!==?|===?)" -i src/` and `strcmp(` on the same names. Comparing a user-provided secret with `==`/`===`/`strcmp` instead of `hash_equals()` → WARN (P2), FAIL (P1) for signatures (see E5).
- Reference for the report: Anthony Ferrara, "It's All About Time" (blog.ircmaxell.com/2014/11/its-all-about-time.html).

---

## E. Authentication

**E1. MFA available, mandatory for privileged users** · A07, API2
- `composer show scheb/2fa-bundle web-auth/webauthn-symfony-bundle 2>/dev/null`; `rg -n "two_factor|TwoFactor|Totp|webauthn|passkey" config/ src/`.
- No MFA at all for an app with an admin/back-office → WARN (P2). MFA available but not enforced for admins → WARN (P2).
- OTP/2FA code verification without rate limit → FAIL (P1) (also covered by B3).

**E2. Re-authentication for sensitive actions** · A07
- Email change, password change, MFA disable, API key creation: check they require the current password or a recent second factor (`UserPasswordHasherInterface::isPasswordValid` on a "current password" field, `IS_AUTHENTICATED_FULLY`, recent-auth checks).
- Missing → WARN (P2) for password/email change, P3 for the rest. Email change without verification of the new address → WARN (P2).
- On Symfony 8.2+, `#[IsGranted('IS_AUTHENTICATED_RECENTLY')]` / `IS_AUTHENTICATED_VERY_RECENTLY` (sudo mode, also usable in `access_control` and `is_recently_authenticated()` expressions) count as PASS and are the fix to suggest; re-authentication then goes through `form_login`, OIDC or a `re_authentication_entry_point`. Before 8.2, suggest a "current password" field checked with `isPasswordValid()`. Note that `IS_AUTHENTICATED_FULLY` alone does not prove a *recent* login.

**E3. JWT configuration** · A07, A04, API2
- Skip (`N/A`) without JWT. `php bin/console debug:config lexik_jwt_authentication` (or the JWT library used).
- `token_ttl` > 3600 without refresh rotation → WARN (P2). Refresh tokens must be stored server-side, so they can be revoked. Long-lived refresh tokens that can't be revoked → WARN (P2).
- Keys: private key or passphrase committed (`git ls-files | rg "jwt/.*\.pem|private\.pem"`) → FAIL (P1). HS256 with a short/weak shared secret → WARN (P2); prefer RS256/ES256.
- Payload: `rg -n "JWTCreatedEvent|onJWTCreated" src/` → sensitive data added to the payload → WARN (P2).
- Browser storage: front-end storing the token in `localStorage` (`rg -n "localStorage\.(setItem|getItem)\(.*(token|jwt)" assets/ -i`) → WARN (P2); prefer `HttpOnly` cookie (`set_cookies`).

**E4. Server-to-server authentication** · API2
- `php bin/console debug:config security` → `stateless`, `access_token`, `custom_authenticators`.
- Bearer tokens/API keys are acceptable; recommend HMAC signatures (P3) for partner integrations where integrity/replay matters. Don't recommend HMAC for browser/mobile clients.

**E5. HMAC done right (if implemented)** · A04, A08
- `rg -n "hash_hmac" src/`.
- Compared with `==`/`===`/`strcmp` instead of `hash_equals()` → FAIL (P1).
- No timestamp window, no nonce/replay protection, or the signed string doesn't cover method + path + query + body → WARN (P2). Nonce store not shared between servers → WARN (P2).

**E6. API secrets storage** · A04
- Entity holding API keys / client secrets. Bearer API keys should be stored hashed and compared in constant time; HMAC secrets must be retrievable, so stored encrypted. Plain text in the database or in committed config → WARN (P2).
- Good: a few app-level secrets in the Symfony secrets vault (`config/secrets/<env>/`, read with `%env(NAME)%`); many per-client secrets encrypted in the database (sodium) with the encryption key in the vault or a KMS. Recommend the vault first: it's built in.

**E7. Incoming webhooks are verified** · A08, API10
- `rg -in "webhook" src/ config/routes*`; for each incoming webhook, the signature must be verified before using the payload (provider SDK, `symfony/webhook` request parser, `hash_hmac` + `hash_equals`).
- FAIL (P1) if a webhook triggers side effects (payments, account changes) without verification.

---

## F. Challenges on critical endpoints

**F1. Bot protection on public forms** · API6, A06
- For registration, password reset, contact, report, comment forms (from B3): `rg -in "recaptcha|hcaptcha|turnstile|altcha|friendlycaptcha|captcha|proof.?of.?work" composer.json src/ templates/ assets/`.
- Registration/password reset with neither a challenge nor a tight rate limit → WARN (P2). With a tight rate limit, missing challenge → P3.

**F2. Challenge on suspicion rather than always** · informational
- If a captcha is shown on every request, mention the UX cost and suggest triggering it from a "soft" rate limiter. Not a WARN.

**F3. Honeypots** · API6
- Hidden unmapped form fields used as traps (`'mapped' => false` + hidden class / `tabindex => -1`). Missing → P3.
- If present, check it can't trap real users: a name browser autofill recognises (`website`, `url`, `phone`, `email2`, `name`…) or a field visible to screen readers (no `aria-hidden="true"` on the row) → WARN (P3).

---

## G. Observability

**G1. Abuse events are logged** · A09
- Rate limit refusals, auth/signature failures, failed challenges, throttled logins (`LoginFailureEvent` listener) produce a log line: `rg -n "logger->(warning|notice|error|info)" src/` near limiter/authenticator/challenge code. None → WARN (P2).

**G2. Dedicated channel and alerting** · A09
- `php bin/console debug:config monolog` → a dedicated channel (e.g. `abuse`, distinct from Symfony's `security` channel); `rg -n "WithMonologChannel|monolog.logger\." src/ config/`.
- Prod handlers sending these events where humans look (`slack`, `slackwebhook`, `telegram`, `symfony_mailer`, `sentry`, a log platform with alerts). Only a file nobody reads → WARN (P2). Alert rules outside the repo → `UNKNOWN`.
- Chat handler without `deduplication` (or equivalent) → WARN (P3).
- Processor adding IP/route/UA (`AsMonologProcessor`, `WebProcessor`) missing → P3.

**G3. Audit trail of sensitive actions** · A09
- Look for explicit audit logging of: successful logins, password/email changes, MFA changes, role/permission changes, API key lifecycle, admin actions (impersonation via `switch_user`, edits on behalf of users, exports).
- `rg -in "audit|LoginSuccessEvent|SwitchUserEvent|activity" src/ config/`; `composer show damienharper/auditor-bundle 2>/dev/null`.
- Missing for authentication and permission events → WARN (P2). Audit data stored in a table the app can freely update/delete → note (P3): recommend append-only or external storage.
- `switch_user` enabled without logging → WARN (P2).

**G4. No secrets in logs** · A09, A04
- `rg -n "logger->\w+\(.*(password|token|secret|authorization|cookie|card|iban)" -i src/`; context arrays including `$request->request->all()`, `$request->getContent()`, `$request->headers->all()`.
- FAIL (P2) if passwords, tokens or full request bodies/headers are logged. Suggest `#[\SensitiveParameter]` on function arguments carrying secrets (`rg -n "SensitiveParameter" src/` to see if it's used at all).

**G5. Error tracking** · A10, A09
- `composer show sentry/sentry-symfony 2>/dev/null`, or Bugsnag/Rollbar/Honeybadger/Datadog/Elastic APM/OpenTelemetry integrations in `composer.json` and `config/`.
- Prod Monolog config sending `error`+ to a tracker or alerting platform counts as PASS.
- None → WARN (P2): unhandled exceptions only end up in files nobody reads.

**G6. No fail-open, no swallowed exceptions in security code** · A10
- `rg -n "catch \(\\\\?(Throwable|Exception)" src/` and `rg -n "catch \([^)]*\) *\{\s*\}" src/` (empty catches; use multiline search if available).
- Focus on security-relevant code: limiters, authenticators, voters, signature/webhook checks, payment confirmation, challenge verification. A broad catch that **continues as if the check passed** → FAIL (P1). A broad catch that logs and refuses → PASS.
- Elsewhere, empty or broad catches without logging → WARN (P3).

**G7. Metrics** · A09
- Informational: dashboards on 4xx/5xx/429 rates and latency per route (APM, Prometheus, Datadog…). Mention if nothing is visible; usually `UNKNOWN`.

---

## H. Supply chain

**H1. PHP dependencies: known vulnerabilities** · A03
- `composer audit --locked --format=plain` (contacts Packagist's advisory DB, that's expected).
- FAIL (P1) per advisory affecting an installed version: package, version, advisory ID, fixed version.

**H2. PHP dependencies: abandoned packages** · A03
- Same command fails on abandoned packages by default since Composer 2.7. Check `composer.json` doesn't turn it off (`config.audit.abandoned` or `config.policy.abandoned` set to `report`/`ignore`/`false` → WARN P3).
- WARN (P2) per abandoned package, with the suggested replacement when Composer gives one.

**H3. JS dependencies** · A03
- AssetMapper: `php bin/console importmap:audit`. npm/yarn/pnpm: `npm audit --omit=dev` (or equivalent) **only if a lock file exists**; don't install anything.
- FAIL (P1) for high/critical advisories in packages shipped to the browser; WARN for the rest.

**H4. Lock files committed and used** · A03, A08
- `git ls-files | rg "^(composer\.lock|importmap\.php|package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$"`.
- Missing lock file for a used package manager → WARN (P2).
- CI/deploy scripts using `composer update` / `npm install` instead of `composer install` / `npm ci` → WARN (P2).

**H5. Install-time code execution limited** · A03, A08
- `composer.json` → `config.allow-plugins`: `true` (allow all) → WARN (P2); a short explicit list → PASS.
- npm install scripts: find the npm version in use (`packageManager` / `engines` in `package.json`, `.nvmrc` / `.node-version`, CI images, Dockerfiles).
  - npm 12+: dependency install scripts are blocked by default; only packages in the `package.json` allowlist written by `npm approve-scripts` run theirs. Review that allowlist: long or unexplained entries → note (P3). `allow-scripts` forced back on globally (`.npmrc`, CI flags) → WARN (P2).
  - npm 11 and earlier: `npm ci` / `npm install` without `--ignore-scripts` in CI/Dockerfiles → note (P3), and suggest upgrading to npm 12.

**H6. Update policy** · A03
- `.github/dependabot.yml` (`cooldown`), `renovate.json` / `.github/renovate.json5` (`minimumReleaseAge`).
- Automated updates without any cooldown → P3. No automated updates and no `composer audit` in CI → WARN (P2).
- CI runs `composer audit` (and the JS equivalent): check `.github/workflows/`, `.gitlab-ci.yml`, etc. Missing → P3.

---

## I. Configuration hygiene

**I1. Secrets not committed** · A02, A04
- `git ls-files | rg "^\.env"` and inspect committed `.env*` files (excluding templates like `.env.dist`): real-looking `APP_SECRET`, `DATABASE_URL` with password, `*_API_KEY`, `*_TOKEN`, `*_SECRET`, `MAILER_DSN` with credentials. **Report location only, never values.**
- `.env` with dev placeholders is normal; `.env.local`, `.env.prod`, `.env.prod.local` with real secrets → FAIL (P1).
- `config/secrets/prod/prod.decrypt.private.php` committed → FAIL (P1).
- Hard-coded secrets: `rg -n "(api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{12,}" -i src/ config/` (review manually).

**I2. Debug and profiler off in production** · A02
- Deployment files (Dockerfile, `compose*.yaml`, K8s, PaaS config, `.env.prod`) → `APP_ENV=prod`, no `APP_DEBUG=1`.
- `config/bundles.php`: `WebProfilerBundle` / `DebugBundle` limited to `dev`/`test`. Enabled for `all`/`prod` → FAIL (P1).
- `UNKNOWN` if prod env vars aren't visible.

**I3. `/_fragment` and `APP_SECRET`** · A02, A08
- `php bin/console debug:config framework fragments` / `esi`. If enabled and `APP_SECRET` looks committed with a real value (I1) → P1, recommend rotating it.

**I4. Generic error pages and API errors** · A02, A10
- Custom error templates: `templates/bundles/TwigBundle/Exception/`. Missing → P3 (Symfony's prod default is already generic).
- API error responses: custom exception listeners/normalizers that include `getTraceAsString()`, `getFile()`, `getLine()`, or the raw `getMessage()` of non-HTTP exceptions → FAIL (P2).
- `rg -n "new (\w+)?HttpException\(" src/` → messages with internal details (SQL, paths, class names) → WARN (P3).

**I5. No default credentials** · A07, A02
- Fixtures: `doctrine/doctrine-fixtures-bundle` must be in `require-dev`; `rg -n "admin|password" src/DataFixtures` → note fixed passwords (fine in dev, but check fixtures can't run in prod).
- Commands/migrations creating a first admin with a hard-coded password: `rg -n "setPassword\(|hashPassword\(" src/Command migrations/` → FAIL (P1) if hard-coded.
- Infra files in the repo: `guest`/`guest` (RabbitMQ), Redis without `requirepass`, default Grafana/pgAdmin/Mailpit/Adminer exposed (`ports:` published on `0.0.0.0` in prod compose files), `adminer.php` / `phpmyadmin` in `public/` → FAIL (P1).

**I6. CORS** · A01, A02
- `composer show nelmio/cors-bundle 2>/dev/null`; `php bin/console debug:config nelmio_cors`; also manual `Access-Control-Allow-Origin` headers: `rg -n "Access-Control-Allow" src/ config/ docker/ 2>/dev/null`.
- FAIL (P1): origin reflected from the request, or `*` / an over-broad regex **with** `allow_credentials: true`.
- WARN (P2): `allow_origin: ['*']` on authenticated endpoints, regex not anchored or with an unescaped/greedy host part (`^https?://.*example\.com` matches `evil-example.com`), CORS enabled on all paths instead of the API ones, recipe default (`localhost` regex) used as-is in prod via `CORS_ALLOW_ORIGIN`.

**I7. Security headers and CSP** · A02, A05
- `nelmio/security-bundle` config, or headers set by listeners / web server config: `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `frame-ancestors` / `X-Frame-Options`, `Strict-Transport-Security`.
- HTML apps without CSP → WARN (P2); `'unsafe-inline'` in `script-src` → note. Pure JSON APIs: at least `nosniff`.

**I8. CSRF and cookies** · A01
- `php bin/console debug:config framework` → `csrf_protection`, `session.cookie_secure`, `cookie_samesite`, `cookie_httponly`.
- State-changing actions outside forms (delete buttons, AJAX `POST`/`DELETE` on session-authenticated routes) must check a token (`isCsrfTokenValid`, `#[IsCsrfTokenValid]`) or rely on Symfony's stateless/same-origin CSRF protection. Missing → WARN (P2).

**I9. Authorisation: voters, deny by default, no IDOR** · A01, API1, API5
- `access_control`: ends with a catch-all requiring authentication (or every firewall is protected); public routes opened explicitly.
- Routes loading a resource by ID (`/{id}`, `/{uuid}`, entity value resolvers): each must check ownership/permission (`#[IsGranted(..., subject)]`, `denyAccessUnlessGranted`, query scoped to the current user). FAIL (P1) for a user-owned resource with no check.
- Admin operations: check admin controllers/API operations are restricted by role, including all HTTP methods (API Platform `security` on each operation). Missing → FAIL (P1).
- `rg -n "getUser\(\)->getId\(\) *[!=]==|->getOwner\(\) *[!=]==" src/Controller` → scattered checks suggest missing voters (P3).

**I10. Password hashing** · A04, A07
- `password_hashers` → `auto` (or bcrypt/argon2/sodium). `plaintext`, `md5`, `sha1`, `sha256` without migration → FAIL (P1).
- User repository implements `PasswordUpgraderInterface` → else P3.
- Password strength: `PasswordStrength` / `NotCompromisedPassword` constraints on registration/change → missing is P3.

**I11. `security.txt`** · A02
- `public/.well-known/security.txt` or a route serving it, with `Contact:` and a non-expired `Expires:` (RFC 9116). Missing → P3.

---

## J. Outside the codebase

Don't fail these; list them under "To verify outside the codebase", with what to check. If relevant config is in the repo (Nginx/Caddy/Apache, compose files, Terraform, K8s), check it and report concretely.

- A CDN/WAF or edge layer in front of the app.
- Edge rules dropping scanner traffic before PHP (`/.env`, `/.git/`, `*.sql`, backups, `/wp-admin`, `/wp-login.php`, `/xmlrpc.php`, `/phpinfo.php`, `*.map` if source maps must stay deployed), e.g. redirection.io's "Block suspicious requests or sensitive files access" and "Block WordPress URLs" recipes, or equivalent CDN/web server rules.
- Back-office restricted (IP allow-list, VPN, separate hostname).
- Rate limits enforced per load balancer node (they multiply with the number of nodes).
- App database user without DDL privileges in production; migrations run with a separate user.
- Internal services (Redis, RabbitMQ, Elasticsearch, admin UIs) not reachable from the Internet.
- Cloud metadata endpoint protected (e.g. IMDSv2 on AWS), which limits SSRF impact.
- An emergency procedure for blocking an attacking IP (edge rule, fail2ban, firewall).
