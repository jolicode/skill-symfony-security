# Checklist: securing a Symfony application

Every point of the "Securing Symfony in the age of AI" series, ready to tick. Each part explains the why and the how; the complete code is in the [`examples/`](examples/) folder. To check everything automatically, use the [audit skill](skills/symfony-security-audit/) (`npx skills add jolicode/skill-symfony-security`).

## Part 1: Trust no input

<!-- TODO: link to part 1 -->

### Input
- [ ] Every input goes through a validated DTO (`#[MapRequestPayload]`, `#[MapQueryString]`, `#[MapUploadedFile]`).
- [ ] Every field has a limit: `Range` for numbers (page size, offset), `Choice` for known values, `Count` for arrays, `Length` for strings.
- [ ] The depth of related-resource includes is limited.
- [ ] The request body size is limited at the web server and PHP level.
- [ ] Sorting and filters go through an allow-list, never a raw field name passed to Doctrine or SQL.
- [ ] Rich HTML is cleaned with the HtmlSanitizer component.
- [ ] Uploads are checked on their content, re-encoded and stored outside the web root, with a generated name.
- [ ] User-provided URLs go through `NoPrivateNetworkHttpClient`, with timeouts and a redirect limit, and the raw response is never returned.

### Access control and exposure
- [ ] Every object is checked by a voter, including in lists, searches, exports and sub-resources.
- [ ] No entity is deserialized straight from the request (no mass assignment).
- [ ] No entity is serialized as-is: output DTOs or serialization groups.
- [ ] `access_control` ends with a catch-all rule that requires authentication.

### Enumeration
- [ ] Login, registration and password reset give the same answer whether the account exists or not (`expose_security_errors: none`).
- [ ] They also answer in the same time: dummy hash for unknown users (built in since Symfony 8.2), emails sent asynchronously.
- [ ] Secrets (tokens, signatures, codes) are compared with `hash_equals()`.
- [ ] Public identifiers are ULIDs, and forbidden resources answer 404.
- [ ] No source maps in production.
- [ ] API documentation and GraphQL introspection are only public if the API is.
- [ ] `debug:router --env=prod` shows no forgotten routes (old API versions, test routes).

### Settings
- [ ] CORS restricted to your front-end origins, on API paths only, never any origin with `allow_credentials`.
- [ ] Generic error pages, and API errors without stack traces.
- [ ] CSRF protection on every action that changes data, `SameSite` cookies.
- [ ] Security headers and CSP (NelmioSecurityBundle).

## Part 2: Slow down bots and protect accounts

<!-- TODO: link to part 2 -->

### Rate limiting
- [ ] `symfony/rate-limiter` is installed, with a global limit on the API.
- [ ] Tight limits protect registration, password reset, email change, contact and report forms.
- [ ] `login_throttling` is enabled on every firewall with a password login.
- [ ] `trusted_proxies` only contains your own proxies.
- [ ] The limiter storage and its lock are shared between servers (Redis).
- [ ] Refusals return a `429` with `Retry-After`.
- [ ] Clients that keep retrying after a `429` are temporarily banned.
- [ ] Limits apply before the firewall, so to unauthenticated requests too.

### Authentication
- [ ] MFA is available to everyone and mandatory for admins.
- [ ] MFA code checks are rate limited.
- [ ] Changing an email or a password, or disabling MFA, asks again for the password or a second factor (Symfony 8.2 sudo mode: `IS_AUTHENTICATED_RECENTLY`, `IS_AUTHENTICATED_VERY_RECENTLY`).
- [ ] JWTs are short-lived, with refresh tokens stored server-side.
- [ ] JWTs use asymmetric keys kept out of the repository, and contain nothing sensitive.
- [ ] Browser clients keep their token in an `HttpOnly` cookie, not in `localStorage`.
- [ ] Server-to-server integrations sign their requests (HMAC, timestamp, nonce), with one secret per client.
- [ ] Incoming webhooks are verified before any processing.

### Challenges
- [ ] A challenge (captcha or proof-of-work) protects critical endpoints above a soft limit.

### Settings
- [ ] No default credentials: fixtures in `require-dev`, no default password, side tools protected.
- [ ] `auto` hasher and `PasswordUpgraderInterface` to upgrade old hashes.
- [ ] Secrets are in the Symfony secrets vault, not in committed `.env` files.

## Part 3: See attacks coming and filter upstream

<!-- TODO: link to part 3 -->

### Observability
- [ ] An `abuse` Monolog channel receives exceeded limits, bans, invalid signatures, failed challenges, throttled logins and honeypots.
- [ ] These events go to Slack (or similar) with deduplication.
- [ ] Abuse logs have a defined retention (IP addresses are personal data).
- [ ] Public forms have a honeypot, hidden from screen readers too.
- [ ] An audit trail records sensitive actions, out of the application's reach.
- [ ] No secret is logged, and sensitive arguments carry `#[\SensitiveParameter]`.
- [ ] An error tracker collects exceptions.
- [ ] No security check fails open (no `catch (\Throwable)` followed by "carry on").
- [ ] A dashboard tracks 4xx, 5xx and 429 rates.

### Supply chain
- [ ] `composer audit` runs in CI and fails on vulnerable or abandoned packages.
- [ ] JS dependencies are audited (`importmap:audit` or `npm audit`).
- [ ] Lock files are committed, and CI installs from them.
- [ ] Automated updates wait a few days (`minimumReleaseAge`, `cooldown`).
- [ ] `config.allow-plugins` is a short, reviewed list; on the npm side, install scripts are limited to a short, committed `npm approve-scripts` allowlist (npm 12+), or disabled with `--ignore-scripts` (npm 11 and earlier).

### Infrastructure
- [ ] Scanner requests (`/.env`, `/.git`, `/wp-admin`…) are dropped before PHP.
- [ ] The back-office is restricted (IP, VPN or separate hostname).
- [ ] An emergency procedure exists to block an IP.

### Settings
- [ ] `APP_ENV=prod` and `APP_DEBUG=0` in production; `APP_SECRET` rotated if it ever leaked.
- [ ] API and admin on separate hostnames, database user without `DROP` or `ALTER` privileges, internal services off the public network.
- [ ] A `/.well-known/security.txt` with a contact address.
