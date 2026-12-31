# LoginLlama PHP Client

Official PHP SDK for [LoginLlama](https://loginllama.app) - AI-powered login security and fraud detection.

## Features

- **Automatic Context Detection**: Auto-detects IP address and User-Agent from Laravel, Symfony, WordPress, and vanilla PHP
- **Configurable IP Source**: Socket address by default, or a trusted proxy header you choose with `ipSource`
- **Framework Support**: Works with Laravel, Symfony, WordPress, and vanilla PHP
- **Middleware Integration**: Drop-in middleware for Laravel and Symfony
- **Webhook Verification**: Built-in HMAC signature verification

## Installation

```bash
composer require joshghent/loginllama
```

Requires PHP 8.3 or higher.

## Quick Start

### Vanilla PHP

The simplest way to use LoginLlama in vanilla PHP - IP and User-Agent are automatically detected from `$_SERVER`:

```php
<?php
require_once 'vendor/autoload.php';

use LoginLlama\LoginLlama;

$loginllama = new LoginLlama('your-api-key');

$user = verifyPassword($_POST['email'], $_POST['password']);
if (!$user) {
    http_response_code(401);
    echo json_encode(['error' => 'Invalid credentials']);
    exit;
}

// IP, User-Agent and the browser's X-LoginLlama-Client header are read from
// $_SERVER. Outages fail open: recommended_action is 'allow' when LoginLlama
// can't be reached.
$result = $loginllama->check((string) $user->id, ['sessionId' => session_id()]);

// A real API error, such as a bad key. Let your error handler see it.
if (isset($result['error'])) {
    throw new RuntimeException($result['message']);
}

switch ($result['recommended_action']) {
    case 'step_up':
        // A second factor if they have one, an emailed code if not.
        askForSecondFactor($user);
        exit;
    case 'deny':
        // Don't say why. It tells an attacker what to change.
        http_response_code(401);
        echo json_encode(['error' => 'Those details did not work.']);
        exit;
}

echo json_encode(['success' => true]);
```

`recommended_action` is `allow` for a score of 0 to 5, `step_up` for 6 and 7,
and `deny` for 8 and up. LoginLlama emails the user about 3 to 5 itself.

### Send the device and time zone from the browser

Your server sees the IP and the user agent. Only the browser knows which
machine it is and what its clock says, which tells apart two laptops running
Chrome on Windows and catches a VPN no list knows. In the browser, use the
JavaScript helper from the `loginllama` npm package and send its value in the
`X-LoginLlama-Client` header:

```javascript
import { collectClientContext } from 'loginllama/browser';

await fetch('/login.php', {
  method: 'POST',
  headers: { 'X-LoginLlama-Client': await collectClientContext() },
  body: new FormData(form)
});
```

`check()` reads the header. With a plain HTML form, put the value in a hidden
field and pass it on: `'clientContext' => $_POST['loginllama_client']`. The
values come from the user's browser, so the SDK drops anything malformed
rather than send it.

### With Request Object

If you have a framework request object, you can pass it explicitly:

```php
$result = $loginllama->check(
    $_POST['email'],
    ['request' => $request]
);
```

### Manual Override

Or provide IP and User-Agent manually:

```php
$result = $loginllama->check('user@example.com', [
    'ipAddress' => '203.0.113.42',
    'userAgent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)...'
]);
```

## Framework Examples

### Laravel

```php
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use LoginLlama\LoginLlama;

class AuthController extends Controller
{
    private LoginLlama $loginllama;

    public function __construct()
    {
        $this->loginllama = new LoginLlama(env('LOGINLLAMA_API_KEY'));
    }

    public function login(Request $request)
    {
        $email = $request->input('email');

        if (!Auth::validate([
            'email' => $email,
            'password' => $request->input('password'),
        ])) {
            return response()->json(['error' => 'Invalid credentials'], 401);
        }

        // Pass Laravel request explicitly for auto-detection
        $result = $this->loginllama->check($email, [
            'request' => $request,
            'geoCountry' => 'US',
            'geoCity' => 'San Francisco'
        ]);

        if ($result['recommended_action'] !== 'allow') {
            return response()->json([
                'error' => 'Suspicious login'
            ], 403);
        }

        return response()->json(['success' => true]);
    }
}
```

### Symfony

```php
<?php

namespace App\Controller;

use LoginLlama\LoginLlama;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Annotation\Route;

class AuthController extends AbstractController
{
    private LoginLlama $loginllama;

    public function __construct()
    {
        $this->loginllama = new LoginLlama($_ENV['LOGINLLAMA_API_KEY']);
    }

    #[Route('/login', methods: ['POST'])]
    public function login(Request $request): JsonResponse
    {
        $email = $request->request->get('email');

        if (!$this->isPasswordValid($email, $request->request->get('password'))) {
            return $this->json(['error' => 'Invalid credentials'], 401);
        }

        // Pass Symfony request explicitly for auto-detection
        $result = $this->loginllama->check($email, [
            'request' => $request
        ]);

        if ($result['recommended_action'] !== 'allow') {
            return $this->json([
                'error' => 'Suspicious login'
            ], 403);
        }

        return $this->json(['success' => true]);
    }
}
```

### WordPress

```php
<?php
// In your theme's functions.php or a custom plugin

add_action('wp_login', function($user_login, $user) {
    require_once ABSPATH . 'vendor/autoload.php';

    $loginllama = new \LoginLlama\LoginLlama(get_option('loginllama_api_key'));

    // wp_login fires after WordPress has verified the password.
    // check() fails open on outages, so there is no try/catch to write.
    $result = $loginllama->check($user_login);

    if ($result['recommended_action'] !== 'allow') {
        // Log suspicious login
        error_log("Suspicious login for user: {$user_login}, risk: {$result['risk_score']}");

        // Optionally block the login
        wp_logout();
        wp_die('Login blocked due to suspicious activity');
    }
}, 10, 2);
```

## API Reference

### `new LoginLlama($apiKey, $baseUrl = null)`

Create a new LoginLlama client.

**Parameters:**
- `$apiKey` (required): Your API key from LoginLlama dashboard
- `$baseUrl` (optional): Custom API endpoint for testing
- `$onUnavailable` (optional): `"open"` (default) or `"closed"` — what `check()` returns when LoginLlama can't be reached. See "Outages fail open" below

```php
use LoginLlama\LoginLlama;

$loginllama = new LoginLlama('your-api-key');
```

### `$loginllama->check($identityKey, $options = [])`

Check a login attempt for suspicious activity.

**Parameters:**
- `$identityKey` (required): User identifier (email, username, user ID, etc.)
- `$options` (optional array):
  - `'ipAddress'`: Override auto-detected IP address
  - `'userAgent'`: Override auto-detected User-Agent
  - `'request'`: Explicit request object (Laravel, Symfony)
  - `'emailAddress'`: User's email address for additional verification
  - `'geoCountry'`: ISO country code (e.g., 'US', 'GB')
  - `'geoCity'`: City name for additional context
  - `'userTimeOfDay'`: Time of login attempt
  - `'timestamp'`: Timestamp of the login attempt (ISO 8601 recommended)
  - `'authenticationOutcome'`: 'success' (default), 'failed', or 'pending'
  - `'privileged'`: `true` for admins and other accounts that would hurt most if taken over. Any risk signal counts for more, and they get 3 failed attempts before a burst rather than 10
  - `'sessionId'`: your session's id. Sent as a SHA-256 hash, so later events can be joined to this login
  - `'clientContext'`: the value from `collectClientContext()`, if it came in the body rather than the `X-LoginLlama-Client` header
  - `'deviceId'`: a device id you already have, such as a mobile app install id
  - `'timezone'`: the browser's IANA time zone, if you collect it yourself

**Returns:** Associative array

```php
[
    'status' => 'success' | 'error' | 'unavailable',
    'message' => 'string',
    'codes' => ['VALID'] | ['IP_ADDRESS_SUSPICIOUS', ...],
    'risk_score' => 0-10, // integer
    'recommended_action' => 'allow' | 'step_up' | 'deny', // absent on an API error
    'environment' => 'production' | 'staging',
    'error' => 'missing_api_key', // only on an API error
    'meta' => [...] // optional
]
```

**Detection Priority:**
1. Explicit `'ipAddress'` and `'userAgent'` in options array
2. Extract from `'request'` object if provided
3. Use stored context from middleware (if used)
4. Fallback to `$_SERVER` superglobal

**Examples:**

```php
// Auto-detect from $_SERVER
$result = $loginllama->check('user@example.com');

// Pass request explicitly (Laravel/Symfony)
$result = $loginllama->check('user@example.com', [
    'request' => $request
]);

// Manual override
$result = $loginllama->check('user@example.com', [
    'ipAddress' => '203.0.113.42',
    'userAgent' => 'Mozilla/5.0...'
]);

// With additional context
$result = $loginllama->check('user@example.com', [
    'emailAddress' => 'user@example.com',
    'geoCountry' => 'US',
    'geoCity' => 'San Francisco'
]);
```

### `$loginllama->middleware()`

Returns middleware callable for Laravel/Symfony that automatically captures request context.

**Laravel Middleware:**
```php
<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use LoginLlama\LoginLlama;

class LoginLlamaMiddleware
{
    private LoginLlama $loginllama;

    public function __construct()
    {
        $this->loginllama = new LoginLlama(env('LOGINLLAMA_API_KEY'));
    }

    public function handle(Request $request, Closure $next)
    {
        $middleware = $this->loginllama->middleware();
        $middleware($request);
        return $next($request);
    }
}
```

**Symfony Event Subscriber:**
```php
<?php

namespace App\EventSubscriber;

use LoginLlama\LoginLlama;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

class LoginLlamaSubscriber implements EventSubscriberInterface
{
    private LoginLlama $loginllama;

    public function __construct()
    {
        $this->loginllama = new LoginLlama($_ENV['LOGINLLAMA_API_KEY']);
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        $middleware = $this->loginllama->middleware();
        $middleware($event->getRequest());
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => 'onKernelRequest',
        ];
    }
}
```

### `LoginLlama::verifyWebhookSignature($payload, $signature, $secret, $timestamp)`

Verify a webhook. The signature is HMAC-SHA256 of `<timestamp>.<raw body>`,
compared in constant time. A delivery more than five minutes old is refused, so
a captured one can't be replayed.

**Parameters:**
- `$payload`: Raw webhook body (string), exactly as received
- `$signature`: Value from `X-LoginLlama-Signature` header
- `$secret`: Webhook secret from LoginLlama dashboard
- `$timestamp`: Value from `X-LoginLlama-Timestamp` header
- `$toleranceSeconds` (optional): how old a delivery may be (default 300)

**Returns:** `bool`

```php
use LoginLlama\LoginLlama;

$payload = file_get_contents('php://input');
$signature = $_SERVER['HTTP_X_LOGINLLAMA_SIGNATURE'] ?? '';
$timestamp = $_SERVER['HTTP_X_LOGINLLAMA_TIMESTAMP'] ?? '';
$secret = getenv('WEBHOOK_SECRET');

if (!LoginLlama::verifyWebhookSignature($payload, $signature, $secret, $timestamp)) {
    http_response_code(401);
    exit('Invalid signature');
}

$event = json_decode($payload, true);
// Handle event...
http_response_code(200);
```

## Login Status Codes

The SDK provides constants for all possible status codes:

```php
use LoginLlama\LoginCheckStatus;

// Example status codes:
LoginCheckStatus::VALID
LoginCheckStatus::IP_ADDRESS_SUSPICIOUS
LoginCheckStatus::KNOWN_BOT
LoginCheckStatus::GEO_IMPOSSIBLE_TRAVEL
LoginCheckStatus::USER_AGENT_SUSPICIOUS
// ... and more
```

## Error Handling

The SDK will throw `\Exception` if required parameters are missing:

```php
use LoginLlama\LoginLlama;

$loginllama = new LoginLlama('your-api-key');

try {
    $result = $loginllama->check('user@example.com');
} catch (\Exception $e) {
    if (str_contains($e->getMessage(), 'IP address could not be detected')) {
        // No IP available - pass ipAddress or request explicitly
    }
    error_log('LoginLlama error: ' . $e->getMessage());
}
```

**Outages fail open by default.** If LoginLlama cannot be reached within 2
seconds, or answers with a server error, `check()` returns
`'status' => 'unavailable'` and `'risk_score' => 0` instead of throwing. Code
that branches on `risk_score`, or on `status === 'error'`, lets the login
through, so an outage on our end never blocks a real user. An error from the
API itself, such as a bad key or an exhausted quota, comes back as
`'status' => 'error'` with the code in `'error'`.

If a false block is safer for your users than a false pass, pass
`onUnavailable: 'closed'`, the fourth argument, to `new LoginLlama(...)`: the
same outage then returns `'risk_score' => 10` and
`'recommended_action' => 'deny'` instead, so a typical check blocks the login. Most teams should leave this on `'open'` — it's what makes an
integration with us survive our outages rather than inherit them.

## IP Detection

The SDK reads the visitor IP from the TCP connection by default (`REMOTE_ADDR`, `$request->ip()`, `$request->getClientIp()`). Forwarding headers such as `X-Forwarded-For` are written by the visitor, so the SDK ignores them unless you say which one your proxy controls with `ipSource`, the third constructor argument:

```php
new LoginLlama\LoginLlama(null, null, 'cloudflare'); // CF-Connecting-IP
new LoginLlama\LoginLlama(null, null, 'vercel'); // X-Real-IP
new LoginLlama\LoginLlama(null, null, 'fly'); // Fly-Client-IP
new LoginLlama\LoginLlama(null, null, ['header' => 'X-My-Client-IP']);
new LoginLlama\LoginLlama(null, null, ['trustedProxies' => 1]); // X-Forwarded-For, counted from the right
```

- `'socket'` (default): the connection peer. Behind a proxy this is the proxy's address, which the API flags as a private network in `meta.warnings`.
- A named source or `['header' => ...]` reads one header. Use one only when your proxy overwrites it.
- `['trustedProxies' => N]` takes the Nth entry from the right of `X-Forwarded-For`, so the entries a visitor typed on the left are never read.

## Environment Variables

You can set your API key as an environment variable:

```bash
export LOGINLLAMA_API_KEY=your-api-key
```

Then initialize without arguments:

```php
$loginllama = new LoginLlama(getenv('LOGINLLAMA_API_KEY'));
```

## Development

```bash
composer lint      # php-cs-fixer dry run
composer format    # apply php-cs-fixer
composer test      # run PHPUnit
composer coverage  # PHPUnit with coverage; fails below 75% line coverage
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request on [GitHub](https://github.com/Loginllama/loginllama.php).

## License

GNU GPL v3

## Support

- Documentation: [loginllama.app/docs](https://loginllama.app/docs)
- Dashboard: [loginllama.app/dashboard](https://loginllama.app/dashboard)
- Issues: [GitHub Issues](https://github.com/Loginllama/loginllama.php/issues)
