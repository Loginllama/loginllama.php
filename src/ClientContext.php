<?php

namespace LoginLlama;

/**
 * The browser's half of a login check: a device id and the time zone, sent by
 * the JavaScript helper collectClientContext() from the loginllama npm
 * package, in the X-LoginLlama-Client header or a form field.
 */
class ClientContext {
    public const HEADER = 'X-LoginLlama-Client';

    /**
     * Read what the browser helper produced. It comes from the user's browser,
     * so anything malformed is dropped rather than sent: the API refuses a bad
     * time zone, and a refused check would block the login.
     */
    public static function parse($value): array {
        $raw = $value;
        if (is_string($value)) {
            $raw = json_decode($value, true);
        }
        if (!is_array($raw)) {
            return [];
        }

        $context = [];
        $deviceId = $raw['device_id'] ?? null;
        if (is_string($deviceId) && $deviceId !== '' && strlen($deviceId) <= 128) {
            $context['device_id'] = $deviceId;
        }
        $timezone = $raw['timezone'] ?? null;
        if (is_string($timezone) && strlen($timezone) <= 64
            && in_array($timezone, \DateTimeZone::listIdentifiers(\DateTimeZone::ALL_WITH_BC), true)) {
            $context['timezone'] = $timezone;
        }
        return $context;
    }

    /** The header from $_SERVER, a Laravel request or a Symfony request. */
    public static function read($request): array {
        if (is_array($request)) {
            return self::parse($request['HTTP_X_LOGINLLAMA_CLIENT'] ?? null);
        }
        if (is_object($request) && method_exists($request, 'header')) {
            return self::parse($request->header(self::HEADER));
        }
        if (is_object($request) && isset($request->headers) && method_exists($request->headers, 'get')) {
            return self::parse($request->headers->get(self::HEADER));
        }
        return [];
    }

    /** SHA-256 of the session id, so a live session token never leaves your server. */
    public static function hashSessionId(string $sessionId): string {
        return hash('sha256', $sessionId);
    }
}
