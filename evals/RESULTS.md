# gitleaks vs ggshield detection eval

Date: 2026-11-29. Versions: gitleaks 8.30.1 (gitleaks-guard scan module, config/gitleaks.toml, --redact), ggshield 1.57.0.
Raw JSON: evals/raw-results.json. Harness: evals/compare.py (generic, generates all fixtures at runtime).

## Method
- 12 positive categories x 5 runtime-generated fake secrets (60 files) plus 22 negatives (placeholders, EXAMPLE key, example.com URLs, UUIDs, hashes, lorem text, env lookups, a random build fingerprint). One fixture per file, random values, nothing real.
- gitleaks: each fixture scanned individually through guardlib.scan.scan_text (82 stdin invocations).
- ggshield: one invocation, `ggshield secret scan path -r --json --yes` on the fixture directory. Content went to GitGuardian; only synthetic data was sent.

## Results (positives detected out of 5)

| Category | gitleaks | ggshield |
|---|---|---|
| aws_access_key | 5 | 0 |
| github_pat | 5 | 0 |
| db_url_password | 5 | 0 |
| generic_api_key (api_key = "...") | 5 | 5 (Generic High Entropy Secret) |
| stripe_live_shape | 5 | 0 |
| slack_bot_shape | 5 | 5 |
| private_key_pem | 5 | 5 |
| jwt_shape | 5 | 5 |
| google_api_key_shape | 5 | 5 (as Generic High Entropy Secret) |
| generic_password (password = "...") | 2 | 5 (Generic Password) |
| npm_token_shape | 5 | 0 |
| sendgrid_shape | 5 | 0 |
| Total positives | 57/60 | 30/60 |
| False positives on 22 negatives | 1 (postgres://user:password@localhost URL, connection-url-password) | 0 |

## Latency (wall time)
- gitleaks: 1.90 s total for 82 scans, mean 23 ms per scan (local, per-call process spawn).
- ggshield: 1.83 s for one directory scan of 82 files (network round trip to GitGuardian). Per-call cost for single-file use was not measured.

## Caveats
- Synthetic fakes only. They show pattern detection, not real-world accuracy. ggshield zero hits on AWS, GitHub, Stripe, npm, SendGrid and DB URL fixtures most likely reflect GitGuardian filtering or validating fake values (unverified assumption: not confirmed against GitGuardian documentation). Real, live credentials may be detected where these were not.
- gitleaks is pattern/entropy based and does not validate, so it flags any well-formed fake; that explains its high recall here and does not imply the same precision on real repos.
- Small corpus (5 per category, 22 negatives, one run, random values). Counts for generic_password (gitleaks 2/5) vary run to run with random entropy.
- ggshield may skip or treat some file contents differently from stdin; a single directory scan was used.
