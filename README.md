# Securing Symfony in the age of AI

Companion repository for the article series "Sécuriser Symfony à l'ère de l'IA" / "Securing Symfony in the age of AI". It contains:

- `skills/symfony-security-audit/`: a skill for AI agents (Claude Code and compatible tools) that audits a Symfony application against every point of the series and writes a report, without changing any code.
- `examples/`: the complete, copy-ready version of the code shown in the articles, which only keep the important lines.
- `CHECKLIST.md` (and [`CHECKLIST.fr.md`](CHECKLIST.fr.md) in French): every point of the series as a checklist to tick.

## Install the skill

```bash
npx skills add jolicode/skill-symfony-security
```

Then ask your agent: "Run a security audit of this Symfony application".

The skill is a static review of the code: its checks map to every category of the OWASP Top 10:2025 and the OWASP API Security Top 10, with a focus on the weaknesses that are cheapest to exploit in Symfony apps. It is not a full OWASP ASVS verification or a penetration test.

## Examples

Targets PHP 8.3+ and Symfony 7.4+ (the short `#[Target]` names used for rate limiters need 7.4).

| File | Article |
|---|---|
| `examples/config/packages/rate_limiter.yaml` | Part 2: every limiter used in the series |
| `examples/src/EventListener/ApiRateLimitListener.php` | Part 2: global API limit, 429 headers, escalation to a temporary ban |
| `examples/src/Controller/RegistrationController.php` | Part 2: hard and soft limits, proof-of-work challenge passed in headers |
| `examples/src/Security/HmacAuthenticator.php` | Part 2: HMAC-signed requests, server side |
| `examples/src/Api/PartnerClient.php` | Part 2: HMAC-signed requests, client side |
| `examples/src/Security/SecretBox.php` | Part 2: per-client secrets stored encrypted, key in the Symfony secrets vault |
| `examples/src/Security/ProofOfWork.php` | Part 2: stateless proof-of-work challenge |
| `examples/assets/pow-worker.js` | Part 2: browser-side solver (Web Worker) |
| `examples/config/packages/security.yaml` | Part 2: `login_throttling`, HMAC firewall |
| `examples/src/EventListener/LoginThrottledListener.php` | Part 3: logging throttled logins |
| `examples/src/Logger/AbuseContextProcessor.php` | Part 3: IP / route / User-Agent context on the `abuse` channel |
| `examples/config/packages/monolog.yaml` | Part 3: `abuse` channel, Slack alerts with deduplication |

These are examples, not a bundle: read them, adapt them, and test them in your own app.

## License

MIT, see [LICENSE](LICENSE).
