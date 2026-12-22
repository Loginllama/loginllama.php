# Agent notes

LoginLlama PHP SDK, published to Packagist as `joshghent/loginllama`. PHP 8.3 or higher with `ext-curl`.
Composer (`composer.lock`). CI runs PHP 8.3. No mise file.

## Commands

- Install: `composer install`
- Test: `composer test` (PHPUnit 10)
- One file: `vendor/bin/phpunit --bootstrap vendor/autoload.php tests/ApiTest.php`
- Syntax lint (CI): `find src tests -name '*.php' -print0 | xargs -0 -n1 php -l`
- No formatter, static analysis or build step is configured.

## Rules

- `tests/ApiTest.php` starts a local server with `php -S`, so the `php` first on PATH must work. A broken mise PHP makes it fail with misleading results.
- PR titles must be conventional commits (`feat:`, `fix:`, `chore:`, ...). CI validates them.
- release-please owns `version` in `composer.json`, `CHANGELOG.md` and `.release-please-manifest.json`. Never edit them by hand.
- The `test` and `betterleaks` checks must pass.
- Public API is semver. Do not rename or remove public methods or constants on `LoginLlama\LoginLlama` or `LoginLlama\Api` without a `feat!:` or `fix!:` title.
- `Api::post()` fails open: curl errors and non-API failures (HTTP 400+ without an `errors` body) return `status: unavailable`, `risk_score: 0`, `recommended_action: allow`. An API error body (bad key, quota) is a real answer and returns `status: error`.
- The client sends the `X-API-KEY` header to `https://loginllama.app/api/v1`.
- Never log or send raw passwords. The SDK takes a user identifier, IP and User-Agent only.

## Layout

- `src/LoginLlama.php`: client, `check()`, outcome constants
- `src/Api.php`: curl wrapper, timeout, fail-open, JSON:API transform
- `src/ContextDetector.php`, `src/IPExtractor.php`, `src/ClientContext.php`: request context detection
- `tests/`: PHPUnit tests; `tests/fixtures/server.php` is the fake API
