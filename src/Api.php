<?php

namespace LoginLlama;

class Api {
    // Long enough for a normal check, short enough not to hold up a login.
    private const TIMEOUT_MS = 2000;

    private $headers;
    private $baseUrl;
    private $onUnavailable;

    // $onUnavailable defaults to "open": most teams would rather let a
    // login through during a LoginLlama outage than lock everyone out over
    // it. Pass "closed" if a blocked login matters more to you than an
    // available one.
    public function __construct($defaultHeaders, $url, $onUnavailable = "open") {
        $this->headers = array_merge([
            "source" => "sdk",
            "X-LOGINLLAMA-SOURCE" => "php-sdk",
            "X-LOGINLLAMA-VERSION" => "1",
            "Content-Type" => "application/json"
        ], $defaultHeaders);
        $this->baseUrl = $url;
        $this->onUnavailable = $onUnavailable;
    }

    // CURLOPT_HTTPHEADER takes "Name: value" lines. Handed the keyed array,
    // PHP drops the keys and curl sends bare values, so the API key and the
    // content type never arrived.
    private function headerLines(): array {
        $lines = [];
        foreach ($this->headers as $name => $value) {
            $lines[] = "$name: $value";
        }
        return $lines;
    }

    public function get($url) {
        $ch = curl_init($this->baseUrl . $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $this->headerLines());
        $response = curl_exec($ch);
        if (curl_errno($ch)) {
            throw new \Exception(curl_error($ch));
        }
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        if ($httpCode >= 400) {
            throw new \Exception("HTTP Error: $httpCode");
        }
        curl_close($ch);
        return json_decode($response, true);
    }

    // Fails open: when LoginLlama cannot answer, the result says so with a
    // risk score of 0 rather than throwing, so an outage never blocks a login.
    public function post($url, $params = []) {
        $ch = curl_init($this->baseUrl . $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($params));
        curl_setopt($ch, CURLOPT_HTTPHEADER, $this->headerLines());
        curl_setopt($ch, CURLOPT_TIMEOUT_MS, self::TIMEOUT_MS);
        $response = curl_exec($ch);
        if (curl_errno($ch)) {
            return $this->unavailable(curl_error($ch));
        }
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $decoded = json_decode($response, true);
        // An error body from the API is a real answer, such as a bad key or an
        // exhausted quota. Anything else that is not OK is an outage.
        if ($httpCode >= 400 && !isset($decoded['errors'])) {
            return $this->unavailable("HTTP $httpCode");
        }
        return $this->transformJsonApiResponse($decoded);
    }

    private function unavailable($message) {
        $score = $this->onUnavailable === 'closed' ? 10 : 0;
        return [
            'status' => 'unavailable',
            'message' => $message,
            'codes' => [],
            // 0 lets the login through on the usual risk_score > 5 check;
            // 10 (max) makes a "closed" integration block it the same way.
            'risk_score' => $score,
            'recommended_action' => self::actionForScore($score),
            'environment' => 'unknown'
        ];
    }

    /** The API's ladder, for an API too old to send recommended_action. */
    public static function actionForScore(int $score): string {
        if ($score >= 8) {
            return 'deny';
        }
        if ($score >= 6) {
            return 'step_up';
        }
        return 'allow';
    }

    private function transformJsonApiResponse($decoded) {
        if (!is_array($decoded)) {
            return $decoded;
        }

        if (isset($decoded['errors']) && is_array($decoded['errors']) && count($decoded['errors']) > 0) {
            $firstError = $decoded['errors'][0];
            return [
                'status' => 'error',
                'message' => $firstError['detail'] ?? $firstError['title'] ?? 'Unknown error',
                'codes' => [],
                'risk_score' => 0,
                'environment' => $decoded['meta']['environment'] ?? 'unknown',
                'error' => $firstError['code'] ?? 'unknown_error',
                'meta' => $decoded['meta'] ?? null
            ];
        }

        if (isset($decoded['data']['attributes']) && is_array($decoded['data']['attributes'])) {
            $attrs = $decoded['data']['attributes'];
            $status = ($attrs['status'] ?? '') === 'pass' ? 'success' : 'error';

            return [
                'status' => $status,
                'message' => $attrs['message'] ?? '',
                'codes' => $attrs['risk_codes'] ?? [],
                'risk_score' => $attrs['risk_score'] ?? 0,
                'recommended_action' => $attrs['recommended_action']
                    ?? self::actionForScore((int) ($attrs['risk_score'] ?? 0)),
                'environment' => $decoded['meta']['environment'] ?? 'production',
                'unrecognized_device' => $attrs['unrecognized_device'] ?? null,
                'authentication_outcome' => $attrs['authentication_outcome'] ?? null,
                'email_sent' => $decoded['meta']['email_sent'] ?? null,
                'meta' => $decoded['meta'] ?? null
            ];
        }

        return $decoded;
    }
}
