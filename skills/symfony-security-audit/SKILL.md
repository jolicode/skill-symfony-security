---
name: symfony-security-audit
description: Audit a Symfony application's security posture against a practical checklist (input validation and caps, mass assignment, SSRF, rate limiting, trusted proxies, enumeration, authentication with MFA/JWT/HMAC, challenges on critical endpoints, abuse alerts, audit trail and exception tracking, PHP and JS supply chain, configuration hygiene including CORS, error pages and default credentials, edge filtering) and produce a prioritised report with file references and suggested fixes. Use this skill whenever the user asks to audit, review, scan, check or harden the security of a Symfony or PHP project, asks "is my Symfony app secure", wants a security checklist or an OWASP-style review run on their codebase, mentions rate limiting, brute force, bots, scrapers, credential stuffing, account enumeration, timing attacks, SSRF, CORS, JWT or vulnerable dependencies on a Symfony app, or prepares a Symfony app for production, even if they don't use the word "audit".
---

# Symfony security audit

This skill reviews a Symfony codebase and reports how well it resists cheap, automated attacks. The philosophy behind it: security is not about blocking every possible threat, it's about stacking enough walls that an attacker gets bored before getting in. So the audit looks for **missing walls**, ranks them by how cheap they are to exploit, and suggests the cheapest fix for each.

The audit is **read-only**. You report; you don't change code unless the user explicitly asks for fixes after reading the report. A security audit that silently edits files is surprising and hard to review.

This is a focused audit, not a full OWASP ASVS verification. It covers the most common and cheapest-to-exploit weaknesses of Symfony apps; say so in the report so nobody reads it as a certification.

## Ground rules

- **Never print secret values.** When you find a secret (in `.env`, config, code, logs), report its location and type (`APP_SECRET in .env.prod, committed`), never its value. The report may be pasted into tickets or chats.
- **Never test against a live environment.** Don't send requests to production or staging URLs, don't brute force, don't fuzz. This is a static review of the code plus local, read-only commands.
- **Local commands only, and only safe ones.** Allowed: reading files, `grep`/`rg`, `git ls-files`, `composer audit`, `composer show`, `php bin/console debug:*` / `lint:*` / `importmap:audit`, `npm audit` (or the yarn/pnpm equivalent) when a lock file exists. Don't install packages, run migrations, load fixtures, or anything that writes to a database or a shared environment.
- **Evidence or it didn't happen.** Every finding cites a file and line (or the command output) that proves it. If you can't tell (e.g. the config lives in infrastructure you can't see), mark it `UNKNOWN` and say what the user should check, rather than guessing.
- **Respect the stack.** Some checks don't apply (no API → HMAC is `N/A`; no front-end build → source maps are `N/A`). Don't penalise a project for not doing something it doesn't need.
- **Search patterns are leads, not verdicts.** A `grep` match is a place to look. Read the surrounding code before reporting it, and drop false positives.

## Workflow

### 1. Understand the project

Before checking anything, build a picture of the app, because the right answer depends on it:

- Symfony and PHP versions: `composer.json` (`require`, `extra.symfony.require`, `config.platform.php`) and `composer.lock`.
- Installed components that matter: `symfony/rate-limiter`, `symfony/security-bundle`, `symfony/validator`, `symfony/html-sanitizer`, `symfony/monolog-bundle`, `symfony/http-client`, `symfony/uid`, `nelmio/security-bundle`, `nelmio/cors-bundle`, `lexik/jwt-authentication-bundle`, `scheb/2fa-bundle`, `api-platform/core`, `sentry/sentry-symfony`, etc.
- Front-end tooling: AssetMapper (`importmap.php`), Webpack Encore (`webpack.config.js`), Vite, or none.
- What kind of app: HTML forms, JSON API, both? Public API consumed by third parties? Back-office? Multi-server deployment?
- Can the kernel boot? Try `php bin/console about` once. If it works, prefer `debug:config` / `debug:router` / `debug:container` / `debug:event-dispatcher` over reading raw YAML, since they show the resolved configuration. If it fails (missing env vars, services down), fall back to reading `config/` statically and say so in the report.

Summarise this in 3–5 lines at the top of the report.

### 2. Run the checks

Go through the areas below. For each check, the detailed "how to verify" (files to read, patterns to search, commands to run) and "what good looks like" are in `references/checks.md`. Read the relevant section of that file before starting each area; it's long, so don't load it all at once.

| Area | What you're looking for |
|---|---|
| A. Input | DTOs + Validator, bounded pagination, allow-listed sort/filter fields, no raw SQL from input, mass assignment, safe uploads, sanitised HTML, SSRF protection, dangerous functions |
| B. Rate limiting | Component installed, global API limit, tight limits on sensitive endpoints, `login_throttling`, shared storage, `429` + `Retry-After`, escalation, limits before authentication |
| C. Client IP and proxies | `trusted_proxies` / `trusted_headers` correct, so IP-based limits and allow-lists can't be bypassed |
| D. Enumeration | Same answer for existing/unknown accounts (login, reset, registration), no timing leaks (dummy hash, async emails, `hash_equals`), non-sequential public IDs (ULID), 404 for forbidden resources, no source maps in prod, API docs / GraphQL introspection exposed on purpose, no stale routes |
| E. Authentication | MFA (at least for admins), rate-limited OTP, re-authentication for sensitive actions, JWT configuration (TTL, refresh rotation, keys, storage), HMAC done right, API secrets storage, webhook signatures |
| F. Challenges | Captcha or proof-of-work on registration / password reset / contact forms, triggered on suspicion, honeypots |
| G. Observability | Abuse events logged in a dedicated channel and alerted with deduplication, audit trail of sensitive actions, no secrets in logs, error tracking, no fail-open / swallowed exceptions in security code |
| H. Supply chain | `composer audit` (vulnerabilities + abandoned), JS audit, lock files committed and used, `allow-plugins`, update cooldown, install scripts |
| I. Configuration hygiene | Secrets, debug/profiler off, `/_fragment`, generic error pages, no default credentials, CORS, security headers + CSP, CSRF + cookies, voters / deny-by-default / IDOR, password hashing, `security.txt` |
| J. Outside the codebase | Edge filtering of scanner traffic, admin restricted, per-node limits, DB privileges, emergency blocking: listed, not failed |

Area J usually isn't visible from the code. Check what you can (Docker/Nginx/Caddy configs, deployment files in the repo) and list the rest under "To verify outside the codebase" instead of failing them.

### 3. Rate each finding

Use exactly these statuses so reports are comparable across projects and over time:

- `PASS`: the wall exists and looks correct.
- `WARN`: the wall exists but has a gap (e.g. rate limiter configured but stored in a local cache with several app servers).
- `FAIL`: the wall is missing where it's needed.
- `N/A`: doesn't apply to this project (say why in a few words).
- `UNKNOWN`: can't be determined from the code (say what to check).

Then give each `WARN`/`FAIL` a priority based on **how cheap it is to exploit × how much it costs you**:

- **P1**: exploitable by a script today with no special knowledge. Examples: no limit on login, registration or OTP; spoofable client IP; raw sort field in SQL; mass assignment of `roles`; SSRF to the internal network; `unserialize()` on user input; debug enabled in prod; known vulnerable dependency; secret committed; default credentials; CORS reflecting any origin with credentials; route loading another user's resource without ownership check.
- **P2**: makes automated abuse noticeably easier, longer-lived or invisible. Examples: no pagination cap, account enumeration (by message or by response time), source maps in prod, no MFA for admins, long-lived JWTs without rotation, no abuse alerting, no error tracking, limiter storage not shared, no CSP, abandoned packages.
- **P3**: hygiene and defence in depth. Examples: no `security.txt`, password rehash missing, no update cooldown, sequential IDs on non-sensitive resources.

### 4. Write the report

Write the report to `security-audit-report.md` at the project root (or print it if the user prefers), using this structure:

```markdown
# Security audit: <project name>

<date> · Symfony <version> · PHP <version> · kernel boot: yes/no

> Focused audit of common, cheap-to-exploit weaknesses. Not a full OWASP ASVS verification.

## Summary
<3–5 lines: what kind of app, overall posture, the 3 most urgent fixes>

| Area | Status |
|---|---|
| A. Input | ⚠️ WARN |
| ... | ... |

## Findings

### P1

#### [B3] No rate limit on registration (FAIL)
- **Evidence**: `src/Controller/RegistrationController.php:42`, no limiter injected; `config/packages/rate_limiter.yaml` defines only `api_global`.
- **Why it matters**: a bot can create accounts in a loop; each one sends a confirmation email from your domain.
- **Suggested fix**: add a `register` limiter (`fixed_window`, 5 per hour per IP) and call `->consume()->ensureAccepted()` in the controller.
- **OWASP**: API4:2023, API6:2023

### P2
...

### P3
...

## Passed checks
<one line each, with evidence>

## To verify outside the codebase
<area J items and any UNKNOWN, each with what to check and where>
```

The OWASP line uses the mapping given for each check in `references/checks.md`; it helps teams that track OWASP categories, but don't spend effort on it beyond copying the mapping.

Keep fixes minimal and idiomatic for the detected Symfony version (attributes, `#[MapRequestPayload]`, `RateLimiterFactoryInterface` on 7.3+, `RateLimiterFactory` before). When a fix is more than a few lines, describe it and offer to implement it rather than dumping a large patch into the report.

### 5. Offer next steps

End by asking whether the user wants you to implement the P1 fixes, one at a time, so each change can be reviewed. Don't start fixing on your own.
