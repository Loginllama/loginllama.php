<?php

// Stands in for the LoginLlama API in ApiTest. The path picks the answer.
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/bad-gateway/login/check') {
    http_response_code(502);
    echo 'Bad Gateway';
} elseif ($path === '/slow/login/check') {
    sleep(5);
    echo '{}';
} elseif ($path === '/quota/login/check') {
    http_response_code(402);
    echo json_encode(['errors' => [['code' => 'quota_exceeded', 'title' => 'Quota']]]);
} elseif ($path === '/echo/login/check') {
    // Answers with the headers it got, so a test can see what was sent.
    echo json_encode(['headers' => [
        'x-api-key' => $_SERVER['HTTP_X_API_KEY'] ?? null,
        'content-type' => $_SERVER['CONTENT_TYPE'] ?? null,
    ]]);
} elseif ($path === '/old-api/login/check') {
    // An API from before recommended_action.
    echo json_encode(['data' => ['type' => 'login_check', 'attributes' => [
        'status' => 'fail', 'risk_score' => 8, 'risk_codes' => [], 'message' => 'x',
    ]], 'meta' => ['environment' => 'production']]);
} elseif ($path === '/pass/login/check') {
    echo json_encode(['data' => ['attributes' => [
        'status' => 'pass', 'risk_score' => 1, 'risk_codes' => ['login_valid'], 'message' => 'ok',
        'recommended_action' => 'step_up', 'unrecognized_device' => true,
    ]], 'meta' => ['environment' => 'sandbox', 'email_sent' => false]]);
} elseif ($path === '/detail-error/login/check') {
    http_response_code(401);
    echo json_encode(['errors' => [['detail' => 'Bad key']], 'meta' => ['environment' => 'sandbox']]);
} elseif ($path === '/non-array/login/check') {
    echo '"plain"';
} elseif ($path === '/get-ok/thing') {
    echo json_encode(['hello' => 'world']);
} elseif ($path === '/get-missing/thing') {
    http_response_code(404);
    echo '{}';
}
