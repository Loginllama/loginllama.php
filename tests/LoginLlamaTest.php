<?php

use PHPUnit\Framework\TestCase;
use LoginLlama\LoginLlama;
use LoginLlama\LoginCheckStatus;
use LoginLlama\Api;
use LoginLlama\ContextDetector;

final class LoginLlamaTest extends TestCase {
    private $loginLlama;
    private $apiMock;
    private array $serverBackup;

    protected function setUp(): void {
        $this->serverBackup = $_SERVER;
        ContextDetector::clearContext();
        $this->apiMock = $this->createMock(Api::class);
        $this->loginLlama = new LoginLlama("mockToken", $this->apiMock);
    }

    protected function tearDown(): void {
        $_SERVER = $this->serverBackup;
        ContextDetector::clearContext();
    }

    private function sentParams(array $options, string $key = 'user'): array {
        $sent = [];
        $this->apiMock->method('post')->willReturnCallback(function ($url, $params) use (&$sent) {
            $sent = $params;
            return ['status' => 'success'];
        });
        $this->loginLlama->check($key, $options);
        return $sent;
    }

    public function testValidLogin() {
        // Mock the post method of the Api class to return a specific response
        $this->apiMock->expects($this->once())
                      ->method('post')
                      ->willReturn([
                          'status' => 'success',
                          'message' => 'Valid login',
                          'codes' => [LoginCheckStatus::VALID]
                      ]);

        $result = $this->loginLlama->check('validUser', [
            'ipAddress' => '192.168.1.1',
            'userAgent' => 'Mozilla/5.0',
        ]);

        $this->assertEquals('success', $result['status']);
        $this->assertEquals('Valid login', $result['message']);
        $this->assertContains(LoginCheckStatus::VALID, $result['codes']);
    }

    public function testInvalidLogin() {
        // Mock the post method of the Api class to return an error response
        $this->apiMock->expects($this->once())
                    ->method('post')
                    ->willReturn([
                        'status' => 'error',
                        'message' => 'Login check failed',
                        'codes' => [LoginCheckStatus::KNOWN_PROXY]
                    ]);

        $result = $this->loginLlama->check('invalidUser', [
            'ipAddress' => '192.168.1.1',
            'userAgent' => 'Mozilla/5.0',
        ]);

        $this->assertEquals('error', $result['status']);
        $this->assertEquals('Login check failed', $result['message']);
        $this->assertContains(LoginCheckStatus::KNOWN_PROXY, $result['codes']);
    }

    public function testReportSuccess() {
        $this->apiMock->expects($this->once())
                      ->method('post')
                      ->with(
                          '/login/check',
                          $this->callback(function ($params) {
                              return $params['authentication_outcome'] === 'success';
                          })
                      )
                      ->willReturn([
                          'status' => 'success',
                          'message' => 'Login recorded',
                          'codes' => [LoginCheckStatus::VALID]
                      ]);

        $result = $this->loginLlama->reportSuccess('user123', [
            'ipAddress' => '192.168.1.1',
            'userAgent' => 'Mozilla/5.0',
        ]);

        $this->assertEquals('success', $result['status']);
    }

    public function testReportFailure() {
        $this->apiMock->expects($this->once())
                      ->method('post')
                      ->with(
                          '/login/check',
                          $this->callback(function ($params) {
                              return $params['authentication_outcome'] === 'failed';
                          })
                      )
                      ->willReturn([
                          'status' => 'success',
                          'message' => 'Failed login recorded',
                          'codes' => []
                      ]);

        $result = $this->loginLlama->reportFailure('user123', [
            'ipAddress' => '192.168.1.1',
            'userAgent' => 'Mozilla/5.0',
        ]);

        $this->assertEquals('success', $result['status']);
    }

    public function testSendsPrivilegedForAnAdmin() {
        $this->apiMock->expects($this->once())
                      ->method('post')
                      ->with(
                          '/login/check',
                          $this->callback(function ($params) {
                              return $params['privileged'] === true;
                          })
                      )
                      ->willReturn(['status' => 'success', 'message' => '', 'codes' => []]);

        $this->loginLlama->check('admin@example.test', [
            'ipAddress' => '192.168.1.1',
            'userAgent' => 'Mozilla/5.0',
            'privileged' => true,
        ]);
    }

    public function testRejectsAnEmptyIdentityKey() {
        $this->expectExceptionMessage('identity_key is required');

        $this->loginLlama->check('');
    }

    public function testExplicitOptionsBeatRequestContextAndServer() {
        ContextDetector::setContext(['REMOTE_ADDR' => '203.0.113.3', 'HTTP_USER_AGENT' => 'Context/1']);
        $request = ['REMOTE_ADDR' => '203.0.113.2', 'HTTP_USER_AGENT' => 'Request/1'];
        $_SERVER['REMOTE_ADDR'] = '203.0.113.4';
        $_SERVER['HTTP_USER_AGENT'] = 'Server/1';

        $sent = $this->sentParams(['ip_address' => '203.0.113.1', 'user_agent' => 'Explicit/1', 'request' => $request]);

        $this->assertSame('203.0.113.1', $sent['ip_address']);
        $this->assertSame('Explicit/1', $sent['user_agent']);
    }

    public function testRequestBeatsContextAndServer() {
        ContextDetector::setContext(['REMOTE_ADDR' => '203.0.113.3', 'HTTP_USER_AGENT' => 'Context/1']);
        $_SERVER['REMOTE_ADDR'] = '203.0.113.4';
        $_SERVER['HTTP_USER_AGENT'] = 'Server/1';

        $sent = $this->sentParams(['request' => ['REMOTE_ADDR' => '203.0.113.2', 'HTTP_USER_AGENT' => 'Request/1']]);

        $this->assertSame('203.0.113.2', $sent['ip_address']);
        $this->assertSame('Request/1', $sent['user_agent']);
    }

    public function testReadsTheUserAgentFromALaravelStyleRequest() {
        $request = new class () {
            public function header($name) {
                return $name === 'User-Agent' ? 'Laravel/1' : null;
            }
            public function ip() {
                return '203.0.113.2';
            }
        };

        $sent = $this->sentParams(['request' => $request]);

        $this->assertSame('Laravel/1', $sent['user_agent']);
        $this->assertSame('203.0.113.2', $sent['ip_address']);
    }

    public function testFillsGapsFromTheStoredContext() {
        ContextDetector::setContext(['REMOTE_ADDR' => '203.0.113.3', 'HTTP_USER_AGENT' => 'Context/1']);
        $_SERVER['REMOTE_ADDR'] = '203.0.113.4';

        $sent = $this->sentParams(['ipAddress' => '203.0.113.1']);

        $this->assertSame('203.0.113.1', $sent['ip_address']);
        $this->assertSame('Context/1', $sent['user_agent']);
    }

    public function testFallsBackToTheServerGlobal() {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.4';
        $_SERVER['HTTP_USER_AGENT'] = 'Server/1';

        $sent = $this->sentParams([]);

        $this->assertSame('203.0.113.4', $sent['ip_address']);
        $this->assertSame('Server/1', $sent['user_agent']);
    }

    public function testThrowsWhenTheIpCannotBeDetected() {
        unset($_SERVER['REMOTE_ADDR']);
        $this->expectExceptionMessage('ip_address could not be detected');

        $this->loginLlama->check('user', ['userAgent' => 'Agent/1']);
    }

    public function testThrowsWhenTheUserAgentCannotBeDetected() {
        unset($_SERVER['HTTP_USER_AGENT']);
        $this->expectExceptionMessage('user_agent could not be detected');

        $this->loginLlama->check('user', ['ipAddress' => '203.0.113.1']);
    }

    public function testSendsTheOptionalFieldsUnderTheirApiNames() {
        $sent = $this->sentParams([
            'ipAddress' => '203.0.113.1',
            'userAgent' => 'Agent/1',
            'emailAddress' => 'a@example.test',
            'geoCountry' => 'GB',
            'geoCity' => 'London',
            'userTimeOfDay' => '09:30',
            'sessionId' => 'sess-1',
            'deviceId' => 'dev-1',
            'timezone' => 'Europe/London',
        ], 'id-1');

        $this->assertSame('id-1', $sent['identity_key']);
        $this->assertSame('a@example.test', $sent['email_address']);
        $this->assertSame('GB', $sent['geo_country']);
        $this->assertSame('London', $sent['geo_city']);
        $this->assertSame('09:30', $sent['user_time_of_day']);
        $this->assertSame(hash('sha256', 'sess-1'), $sent['session_id']);
        $this->assertSame('dev-1', $sent['device_id']);
        $this->assertSame('Europe/London', $sent['timezone']);
        $this->assertFalse($sent['privileged']);
    }

    public function testAcceptsSnakeCaseOptions() {
        $sent = $this->sentParams([
            'ip_address' => '203.0.113.1',
            'user_agent' => 'Agent/1',
            'email_address' => 'a@example.test',
            'authentication_outcome' => 'pending',
        ]);

        $this->assertSame('a@example.test', $sent['email_address']);
        $this->assertSame('pending', $sent['authentication_outcome']);
    }

    public function testMiddlewareStoresTheRequestForLaterChecks() {
        $this->loginLlama->middleware()(['REMOTE_ADDR' => '203.0.113.5', 'HTTP_USER_AGENT' => 'Mw/1']);

        $sent = $this->sentParams([]);

        $this->assertSame('203.0.113.5', $sent['ip_address']);
        $this->assertSame('Mw/1', $sent['user_agent']);
    }

    public function testMiddlewareDefaultsToTheServerGlobal() {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.6';
        $_SERVER['HTTP_USER_AGENT'] = 'Mw/2';

        $this->loginLlama->middleware()();

        $this->assertSame('203.0.113.6', ContextDetector::getContext()->ipAddress);
    }

    public function testPassesAnExplicitOutcomeThrough() {
        $sent = $this->sentParams(['ipAddress' => '203.0.113.1', 'userAgent' => 'Agent/1', 'authenticationOutcome' => 'pending']);

        $this->assertSame('pending', $sent['authentication_outcome']);
    }

    public function testAcceptsAFreshSignature() {
        $sig = hash_hmac('sha256', '1000.{"a":1}', 'secret');

        $this->assertTrue(LoginLlama::verifyWebhookSignature('{"a":1}', $sig, 'secret', '1000', 300, 1100));
    }

    public function testRejectsAWrongSignature() {
        $this->assertFalse(LoginLlama::verifyWebhookSignature('{"a":1}', 'bad', 'secret', '1000', 300, 1000));
    }

    public function testRejectsATamperedPayload() {
        $sig = hash_hmac('sha256', '1000.{"a":1}', 'secret');

        $this->assertFalse(LoginLlama::verifyWebhookSignature('{"a":2}', $sig, 'secret', '1000', 300, 1000));
    }

    public function testRejectsAStaleDelivery() {
        $sig = hash_hmac('sha256', '1000.body', 'secret');

        $this->assertFalse(LoginLlama::verifyWebhookSignature('body', $sig, 'secret', '1000', 300, 1301));
        $this->assertTrue(LoginLlama::verifyWebhookSignature('body', $sig, 'secret', '1000', 300, 1300));
    }

    /** @dataProvider unusableWebhookInputs */
    public function testRejectsMissingWebhookInputs(?string $signature, string $secret, ?string $timestamp) {
        $this->assertFalse(LoginLlama::verifyWebhookSignature('body', $signature, $secret, $timestamp, 300, 1000));
    }

    public static function unusableWebhookInputs(): array {
        return [
            'no signature' => [null, 'secret', '1000'],
            'empty secret' => ['sig', '', '1000'],
            'no timestamp' => ['sig', 'secret', null],
            'non-numeric timestamp' => ['sig', 'secret', 'abc'],
        ];
    }
}
