<?php

namespace LoginLlama;

use LoginLlama\Api;
use LoginLlama\ContextDetector;
use LoginLlama\IPExtractor;

define('LOGINLLAMA_API_ENDPOINT', 'https://loginllama.app/api/v1');

/**
 * Status codes returned by the LoginLlama API
 */
class LoginCheckStatus {
    public const VALID = "login_valid";
    public const IP_ADDRESS_SUSPICIOUS = "ip_address_suspicious";
    public const DEVICE_FINGERPRINT_SUSPICIOUS = "device_fingerprint_suspicious";
    public const LOCATION_FINGERPRINT_SUSPICIOUS = "location_fingerprint_suspicious";
    public const BEHAVIORAL_FINGERPRINT_SUSPICIOUS = "behavioral_fingerprint_suspicious";
    public const KNOWN_TOR_EXIT_NODE = "known_tor_exit_node";
    public const KNOWN_PROXY = "known_proxy";
    public const KNOWN_VPN = "known_vpn";
    public const KNOWN_BOTNET = "known_botnet";
    public const KNOWN_BOT = "known_bot";
    public const IP_ADDRESS_NOT_USED_BEFORE = "ip_address_not_used_before";
    public const DEVICE_FINGERPRINT_NOT_USED_BEFORE = "device_fingerprint_not_used_before";
    public const AI_DETECTED_SUSPICIOUS = "ai_detected_suspicious";
    public const NEW_LOGIN_LOCATION = "new_login_location";
    public const IMPOSSIBLE_TRAVEL_DETECTED = "impossible_travel_detected";
    public const GEO_MISMATCH_DETECTED = "geo_mismatch_detected";
    public const AFTER_FAILURE_BURST = "after_failure_burst";
    public const IP_PASSWORD_SPRAYING = "ip_password_spraying";
    public const PRIVILEGED_ACCOUNT = "privileged_account";
    public const TIMEZONE_MISMATCH = "timezone_mismatch";
}

/**
 * Authentication outcome values for tracking login results
 */
class AuthenticationOutcome {
    /** User's credentials were valid (default) */
    public const SUCCESS = "success";
    /** User's credentials were invalid (wrong password, MFA failed, etc.) */
    public const FAILED = "failed";
    /** Pre-auth check, outcome not yet known */
    public const PENDING = "pending";
}

/**
 * LoginLlama client for detecting suspicious login attempts
 */
class LoginLlama {
    private Api $api;
    private string $token;
    /** @var string|array */
    private $ipSource;

    /**
     * Create a new LoginLlama client
     *
     * @param string|null $apiToken API key (defaults to LOGINLLAMA_API_KEY env var)
     * @param Api|null $api Custom API instance for testing
     * @param string|array $ipSource Where the visitor IP comes from: 'socket' (default),
     *                               'cloudflare', 'vercel', 'fly', ['header' => name] or
     *                               ['trustedProxies' => n]
     * @param string $onUnavailable "open" (default) or "closed" — what
     *   check() returns when LoginLlama can't be reached. "open" gives
     *   risk_score 0 (login goes ahead); "closed" gives risk_score 10
     *   (max), so a typical risk_score check blocks it instead. Most
     *   integrations should leave this on "open".
     */
    public function __construct(?string $apiToken = null, ?Api $api = null, $ipSource = 'socket', string $onUnavailable = "open") {
        $this->ipSource = $ipSource;
        $this->token = $apiToken ?: (getenv("LOGINLLAMA_API_KEY") ?: '');
        $this->api = $api ?: new Api(["X-API-KEY" => $this->token], LOGINLLAMA_API_ENDPOINT, $onUnavailable);
    }

    /**
     * Check a login attempt for suspicious activity
     *
     * IP address and User-Agent are automatically detected from:
     * 1. Explicit overrides in options
     * 2. Explicit request object in options
     * 3. Context (if middleware is used)
     * 4. Global $_SERVER (fallback)
     *
     * @param string $identityKey User identifier (email, username, user ID, etc.)
     * @param array $options Optional overrides and additional context
     *                       - ipAddress: Override auto-detected IP
     *                       - userAgent: Override auto-detected User-Agent
     *                       - emailAddress: User's email
     *                       - geoCountry: Country name or ISO code
     *                       - geoCity: City name
     *                       - userTimeOfDay: User's local time in HH:mm format
     *                       - timestamp: Timestamp of the login attempt (ISO 8601 recommended)
     *                       - authenticationOutcome: 'success' (default), 'failed', or 'pending'
     *                       - privileged: true for admins and other accounts that would hurt
     *                         most if taken over. Any risk signal counts for more, and they
     *                         get 3 failed attempts before a burst rather than 10
     *                       - sessionId: your session's id, sent as a SHA-256 hash so later
     *                         events can be joined to this login
     *                       - clientContext: the value collectClientContext() produced in the
     *                         browser, if it came in the body. Read from the
     *                         X-LoginLlama-Client header automatically otherwise
     *                       - deviceId: a device id you already have, such as an app install id
     *                       - timezone: the browser's IANA time zone, if you collect it yourself
     *                       - request: Framework request object
     * @return array Login check result
     * @throws \Exception If required parameters cannot be detected
     *
     * @example
     * // Auto-detect from global $_SERVER
     * $result = $loginllama->check('user@example.com');
     *
     * @example
     * // Laravel with Request object
     * public function login(Request $request) {
     *     $result = $loginllama->check($request->input('email'), [
     *         'request' => $request
     *     ]);
     * }
     *
     * @example
     * // Manual override
     * $result = $loginllama->check('user@example.com', [
     *     'ipAddress' => '1.2.3.4',
     *     'userAgent' => 'Custom/1.0'
     * ]);
     *
     * @example
     * // Pre-auth check
     * $result = $loginllama->check($email, [
     *     'authenticationOutcome' => AuthenticationOutcome::PENDING,
     *     'request' => $request
     * ]);
     */
    public function check(string $identityKey, array $options = []): array {
        if (empty($identityKey)) {
            throw new \Exception("identity_key is required");
        }

        $ipAddress = $options['ipAddress'] ?? $options['ip_address'] ?? null;
        $userAgent = $options['userAgent'] ?? $options['user_agent'] ?? null;
        $request = $options['request'] ?? null;

        // Priority 1: Explicit overrides (already set)

        // Priority 2: Extract from explicit request
        if ($request && (!$ipAddress || !$userAgent)) {
            if (!$ipAddress) {
                $ipAddress = IPExtractor::extract($request, $this->ipSource);
            }
            if (!$userAgent) {
                $userAgent = $this->extractUserAgent($request);
            }
        }

        // Priority 3: Check stored context
        if (!$ipAddress || !$userAgent) {
            $context = ContextDetector::getContext();
            if ($context) {
                if (!$ipAddress) {
                    $ipAddress = $context->ipAddress;
                }
                if (!$userAgent) {
                    $userAgent = $context->userAgent;
                }
            }
        }

        // Priority 4: Fallback to $_SERVER
        if (!$ipAddress || !$userAgent) {
            if (!$ipAddress) {
                $ipAddress = IPExtractor::extract($_SERVER, $this->ipSource);
            }
            if (!$userAgent) {
                $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? null;
            }
        }

        // Validation
        if (!$ipAddress) {
            throw new \Exception(
                "ip_address could not be detected. Pass 'ipAddress' or 'request' in options."
            );
        }
        if (!$userAgent) {
            throw new \Exception(
                "user_agent could not be detected. Pass 'userAgent' or 'request' in options."
            );
        }

        // The browser's half: a value passed in wins over the request header.
        $client = array_merge(
            ClientContext::read($request ?? $_SERVER),
            ClientContext::parse($options['clientContext'] ?? $options['client_context'] ?? null),
            ClientContext::parse([
                'device_id' => $options['deviceId'] ?? $options['device_id'] ?? null,
                'timezone' => $options['timezone'] ?? null,
            ])
        );
        $sessionId = $options['sessionId'] ?? $options['session_id'] ?? null;

        return $this->api->post("/login/check", [
            'ip_address' => $ipAddress,
            'user_agent' => $userAgent,
            'identity_key' => $identityKey,
            'email_address' => $options['emailAddress'] ?? $options['email_address'] ?? null,
            'geo_country' => $options['geoCountry'] ?? $options['geo_country'] ?? null,
            'geo_city' => $options['geoCity'] ?? $options['geo_city'] ?? null,
            'user_time_of_day' => $options['userTimeOfDay'] ?? $options['user_time_of_day'] ?? null,
            'timestamp' => $options['timestamp'] ?? null,
            'authentication_outcome' => $options['authenticationOutcome'] ?? $options['authentication_outcome'] ?? null,
            'privileged' => (bool) ($options['privileged'] ?? false),
            'session_id' => $sessionId ? ClientContext::hashSessionId((string) $sessionId) : null,
            'device_id' => $client['device_id'] ?? null,
            'timezone' => $client['timezone'] ?? null,
        ]);
    }

    /**
     * Report a successful authentication
     *
     * Use this after the user has successfully authenticated with your system.
     * This is a convenience method equivalent to:
     * `check($identityKey, ['authenticationOutcome' => 'success', ...])`
     *
     * @param string $identityKey User identifier (email, username, user ID, etc.)
     * @param array $options Optional overrides and additional context
     * @return array Login check result
     * @throws \Exception If required parameters cannot be detected
     *
     * @example
     * // After successful login
     * if ($authResult->success) {
     *     $loginllama->reportSuccess($user->id, ['request' => $request]);
     * }
     */
    public function reportSuccess(string $identityKey, array $options = []): array {
        $options['authenticationOutcome'] = AuthenticationOutcome::SUCCESS;
        return $this->check($identityKey, $options);
    }

    /**
     * Report a failed authentication attempt
     *
     * Use this when the user's credentials are invalid (wrong password, MFA failed, etc.).
     * This helps LoginLlama detect brute force and credential stuffing attacks.
     *
     * @param string $identityKey User identifier (email, username, user ID, etc.)
     * @param array $options Optional overrides and additional context
     * @return array Login check result
     * @throws \Exception If required parameters cannot be detected
     *
     * @example
     * // After failed login
     * if (!$authResult->success) {
     *     $loginllama->reportFailure($email, ['request' => $request]);
     * }
     */
    public function reportFailure(string $identityKey, array $options = []): array {
        $options['authenticationOutcome'] = AuthenticationOutcome::FAILED;
        return $this->check($identityKey, $options);
    }

    /**
     * Create middleware for frameworks
     *
     * This middleware stores request information in static context,
     * allowing check() to automatically access IP and User-Agent.
     *
     * @return callable Middleware function
     *
     * @example
     * // Laravel (Middleware class)
     * use LoginLlama\ContextDetector;
     *
     * class LoginLlamaMiddleware {
     *     public function handle($request, Closure $next) {
     *         ContextDetector::setContext($request);
     *         return $next($request);
     *     }
     * }
     *
     * @example
     * // Vanilla PHP
     * $loginllama = new LoginLlama\LoginLlama();
     * $loginllama->middleware()(); // Call middleware
     * $result = $loginllama->check($email); // Auto-detected
     */
    public function middleware(): callable {
        return function ($request = null) {
            ContextDetector::setContext($request ?? $_SERVER, $this->ipSource);
        };
    }

    /**
     * Extract User-Agent from request
     *
     * @param mixed $request Request object or array
     * @return string|null User-Agent or null
     */
    /**
     * Verify a webhook from LoginLlama.
     *
     * The signature is HMAC-SHA256 of "<timestamp>.<raw body>", from the
     * X-LoginLlama-Signature and X-LoginLlama-Timestamp headers. A delivery
     * more than five minutes old is refused, so a captured one can't be
     * replayed.
     */
    public static function verifyWebhookSignature(
        string $payload,
        ?string $signature,
        string $secret,
        ?string $timestamp,
        int $toleranceSeconds = 300,
        ?int $now = null
    ): bool {
        if (!$signature || $secret === '' || !$timestamp || !ctype_digit($timestamp)) {
            return false;
        }
        if (abs(($now ?? time()) - (int) $timestamp) > $toleranceSeconds) {
            return false;
        }
        $expected = hash_hmac('sha256', $timestamp . '.' . $payload, $secret);
        return hash_equals($expected, $signature);
    }

    private function extractUserAgent($request): ?string {
        if (is_array($request)) {
            return $request['HTTP_USER_AGENT'] ?? null;
        }
        if (is_object($request) && method_exists($request, 'header')) {
            return $request->header('User-Agent');
        }
        if (is_object($request) && method_exists($request, 'headers')) {
            return $request->headers->get('User-Agent');
        }
        return null;
    }
}
