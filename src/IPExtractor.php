<?php

namespace LoginLlama;

/**
 * Extracts the client IP from a request. The integrator chooses the source,
 * because only they know which proxy header a visitor cannot forge.
 * The default is the TCP peer address.
 */
class IPExtractor {
    private const NAMED_HEADERS = [
        'cloudflare' => 'CF-Connecting-IP',
        'vercel' => 'X-Real-IP',
        'fly' => 'Fly-Client-IP',
    ];

    /**
     * Extract the client IP from a request
     *
     * @param mixed $request Request object or $_SERVER array
     * @param string|array $ipSource 'socket' (default), 'cloudflare', 'vercel', 'fly',
     *                               ['header' => name] or ['trustedProxies' => n]
     * @return string|null IP address or null
     */
    public static function extract($request, $ipSource = 'socket'): ?string {
        if ($request === null) {
            $request = $_SERVER;
        }

        if ($ipSource === 'socket') {
            return self::getDirectIP($request);
        }

        if (is_string($ipSource)) {
            return self::fromHeader($request, self::NAMED_HEADERS[$ipSource]);
        }

        if (isset($ipSource['header'])) {
            return self::fromHeader($request, $ipSource['header']);
        }

        return self::fromTrustedProxies($request, (int) $ipSource['trustedProxies']);
    }

    private static function fromHeader($request, string $name): ?string {
        $value = trim((string) self::getHeader($request, $name));
        return self::isValidIP($value) ? $value : null;
    }

    /**
     * Walk X-Forwarded-For from the right. Each trusted proxy appends the
     * address it saw, so the entry left of the trusted hops is the client.
     * Entries further left are visitor-controlled and never read.
     */
    private static function fromTrustedProxies($request, int $trustedProxies): ?string {
        $header = self::getHeader($request, 'X-Forwarded-For');
        if (!$header || $trustedProxies < 1) {
            return null;
        }
        $chain = array_map('trim', explode(',', $header));
        if ($trustedProxies > count($chain)) {
            return null;
        }
        $ip = $chain[count($chain) - $trustedProxies];
        return self::isValidIP($ip) ? $ip : null;
    }

    /**
     * Validate IPv4 or IPv6 address format
     *
     * @param string $ip IP address
     * @return bool True if valid IP format
     */
    private static function isValidIP(string $ip): bool {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6) !== false;
    }

    /**
     * Get header from request (framework-agnostic)
     *
     * @param mixed $request Request object or $_SERVER array
     * @param string $name Header name
     * @return string|null Header value or null
     */
    private static function getHeader($request, string $name): ?string {
        // Array ($_SERVER)
        if (is_array($request)) {
            $serverKey = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
            return $request[$serverKey] ?? null;
        }

        // Laravel Request
        if (is_object($request) && method_exists($request, 'header')) {
            return $request->header($name);
        }

        // Symfony Request: headers is a public HeaderBag property
        if (is_object($request) && isset($request->headers) && method_exists($request->headers, 'get')) {
            return $request->headers->get($name);
        }

        return null;
    }

    /**
     * Get direct connection IP
     *
     * @param mixed $request Request object or $_SERVER array
     * @return string|null Direct IP or null
     */
    private static function getDirectIP($request): ?string {
        // Array ($_SERVER)
        if (is_array($request)) {
            return $request['REMOTE_ADDR'] ?? null;
        }

        // Laravel Request
        if (is_object($request) && method_exists($request, 'ip')) {
            return $request->ip();
        }

        // Symfony Request
        if (is_object($request) && method_exists($request, 'getClientIp')) {
            return $request->getClientIp();
        }

        return null;
    }
}
