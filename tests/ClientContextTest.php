<?php

use PHPUnit\Framework\TestCase;
use LoginLlama\ClientContext;
use LoginLlama\LoginLlama;
use LoginLlama\Api;

final class ClientContextTest extends TestCase {
    public function testParsesWhatTheBrowserHelperSends() {
        $this->assertSame(
            ['device_id' => 'tm_abc', 'timezone' => 'Europe/London'],
            ClientContext::parse('{"device_id":"tm_abc","timezone":"Europe/London"}')
        );
    }

    public function testDropsATimeZoneTheApiWouldRefuse() {
        $this->assertSame([], ClientContext::parse('{"timezone":"Not/AZone"}'));
    }

    public function testDropsABadDeviceIdAndAnythingNotJson() {
        $this->assertSame([], ClientContext::parse(['device_id' => str_repeat('x', 129)]));
        $this->assertSame([], ClientContext::parse(['device_id' => 42]));
        $this->assertSame([], ClientContext::parse('not json'));
        $this->assertSame([], ClientContext::parse(null));
    }

    public function testReadsTheHeaderFromServerVariables() {
        $this->assertSame(
            ['device_id' => 'd'],
            ClientContext::read(['HTTP_X_LOGINLLAMA_CLIENT' => '{"device_id":"d"}'])
        );
    }

    public function testCheckSendsTheHashedSessionAndClientContext() {
        $api = $this->createMock(Api::class);
        $api->expects($this->once())
            ->method('post')
            ->with('/login/check', $this->callback(function ($params) {
                return $params['session_id'] === hash('sha256', 'sess_1')
                    && $params['device_id'] === 'tm'
                    && $params['timezone'] === 'Asia/Tokyo';
            }))
            ->willReturn(['status' => 'success', 'codes' => [], 'risk_score' => 0]);

        (new LoginLlama('key', $api))->check('user', [
            'request' => [
                'REMOTE_ADDR' => '203.0.113.9',
                'HTTP_USER_AGENT' => 'Mozilla/5.0',
                'HTTP_X_LOGINLLAMA_CLIENT' => '{"device_id":"tm","timezone":"Asia/Tokyo"}',
            ],
            'sessionId' => 'sess_1',
        ]);
    }

    public function testVerifiesAFreshTimestampedWebhook() {
        $now = 1800000000;
        $payload = '{"event":"login.checked"}';
        $sign = fn ($ts, $body) => hash_hmac('sha256', "$ts.$body", 'secret');

        $this->assertTrue(LoginLlama::verifyWebhookSignature($payload, $sign($now - 10, $payload), 'secret', (string) ($now - 10), 300, $now));
        $this->assertFalse(LoginLlama::verifyWebhookSignature($payload, $sign($now - 301, $payload), 'secret', (string) ($now - 301), 300, $now));
        $this->assertFalse(LoginLlama::verifyWebhookSignature('{}', $sign($now, $payload), 'secret', (string) $now, 300, $now));
        $this->assertFalse(LoginLlama::verifyWebhookSignature($payload, $sign($now, $payload), 'secret', null, 300, $now));
    }
}
