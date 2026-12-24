<?php

use LoginLlama\IPExtractor;
use LoginLlama\LoginLlama;
use LoginLlama\Api;
use PHPUnit\Framework\TestCase;

final class IPExtractorTest extends TestCase {
    private const SPOOFED = '198.51.100.7';
    private const CLIENT = '203.0.113.42';
    private const PROXY = '192.0.2.10';

    private function server(array $headers): array {
        return array_merge(['REMOTE_ADDR' => self::PROXY], $headers);
    }

    public function testForgedForwardedForIsIgnoredByDefault(): void {
        $request = $this->server(['HTTP_X_FORWARDED_FOR' => self::SPOOFED . ', ' . self::CLIENT]);

        $this->assertSame(self::PROXY, IPExtractor::extract($request));
    }

    public function testForwardingHeadersAreIgnoredByDefault(): void {
        $request = $this->server([
            'HTTP_CF_CONNECTING_IP' => self::SPOOFED,
            'HTTP_X_REAL_IP' => self::SPOOFED,
            'HTTP_TRUE_CLIENT_IP' => self::SPOOFED,
        ]);

        $this->assertSame(self::PROXY, IPExtractor::extract($request));
    }

    public function testNamedSourcesReadOneHeader(): void {
        $request = $this->server([
            'HTTP_X_FORWARDED_FOR' => self::SPOOFED,
            'HTTP_CF_CONNECTING_IP' => '1.1.1.1',
            'HTTP_X_REAL_IP' => '2.2.2.2',
            'HTTP_FLY_CLIENT_IP' => '3.3.3.3',
            'HTTP_X_MY_IP' => '4.4.4.4',
        ]);

        $this->assertSame('1.1.1.1', IPExtractor::extract($request, 'cloudflare'));
        $this->assertSame('2.2.2.2', IPExtractor::extract($request, 'vercel'));
        $this->assertSame('3.3.3.3', IPExtractor::extract($request, 'fly'));
        $this->assertSame('4.4.4.4', IPExtractor::extract($request, ['header' => 'X-My-IP']));
    }

    public function testNamedSourceWithInvalidValueGivesNull(): void {
        $request = $this->server(['HTTP_CF_CONNECTING_IP' => 'not-an-ip']);

        $this->assertNull(IPExtractor::extract($request, 'cloudflare'));
    }

    public function testTrustedProxiesCountsFromTheRight(): void {
        $request = $this->server(['HTTP_X_FORWARDED_FOR' => self::SPOOFED . ', 1.1.1.1, 2.2.2.2']);

        $this->assertSame('2.2.2.2', IPExtractor::extract($request, ['trustedProxies' => 1]));
        $this->assertSame('1.1.1.1', IPExtractor::extract($request, ['trustedProxies' => 2]));
    }

    public function testTrustedProxiesBeyondTheChainNeverReadsTheFirstEntry(): void {
        $request = $this->server(['HTTP_X_FORWARDED_FOR' => self::SPOOFED]);

        $this->assertNull(IPExtractor::extract($request, ['trustedProxies' => 2]));
    }

    public function testSymfonyStyleRequestWithHeadersProperty(): void {
        $request = new class () {
            public $headers;
            public function __construct() {
                $this->headers = new class () {
                    public function get(string $name): ?string {
                        return $name === 'CF-Connecting-IP' ? '1.1.1.1' : null;
                    }
                };
            }
        };

        $this->assertSame('1.1.1.1', IPExtractor::extract($request, 'cloudflare'));
    }

    public function testCheckScoresTheSocketAddressNotAForgedHeader(): void {
        $api = $this->createMock(Api::class);
        $api->expects($this->once())
            ->method('post')
            ->with($this->anything(), $this->callback(fn ($body) => $body['ip_address'] === self::PROXY))
            ->willReturn(['status' => 'success', 'message' => 'ok', 'codes' => []]);
        $client = new LoginLlama('t', $api);

        $client->check('u', ['request' => $this->server([
            'HTTP_X_FORWARDED_FOR' => self::SPOOFED,
            'HTTP_USER_AGENT' => 'ua',
        ])]);
    }

    public function testCheckUsesTheConfiguredIpSource(): void {
        $api = $this->createMock(Api::class);
        $api->expects($this->once())
            ->method('post')
            ->with($this->anything(), $this->callback(fn ($body) => $body['ip_address'] === '1.1.1.1'))
            ->willReturn(['status' => 'success', 'message' => 'ok', 'codes' => []]);
        $client = new LoginLlama('t', $api, 'cloudflare');

        $client->check('u', ['request' => $this->server([
            'HTTP_X_FORWARDED_FOR' => self::SPOOFED,
            'HTTP_CF_CONNECTING_IP' => '1.1.1.1',
            'HTTP_USER_AGENT' => 'ua',
        ])]);
    }

    public function testFallsBackToTheDirectAddress() {
        $this->assertSame(self::PROXY, IPExtractor::extract($this->server([])));
    }

    public function testReturnsNullWithNoAddressAtAll() {
        $this->assertNull(IPExtractor::extract([]));
    }

    public function testUsesServerGlobalWhenGivenNull() {
        $original = $_SERVER;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.50';
        try {
            $this->assertSame('203.0.113.50', IPExtractor::extract(null));
        } finally {
            $_SERVER = $original;
        }
    }

    public function testLaravelStyleRequestFallsBackToIp() {
        $request = new class () {
            public function header($name) {
                return null;
            }
            public function ip() {
                return '198.51.100.8';
            }
        };

        $this->assertSame('198.51.100.8', IPExtractor::extract($request));
    }

    public function testSymfonyStyleRequestFallsBackToClientIp() {
        $request = new class () {
            public function getClientIp() {
                return '198.51.100.9';
            }
        };

        $this->assertSame('198.51.100.9', IPExtractor::extract($request));
    }

    public function testUnknownObjectGivesNull() {
        $this->assertNull(IPExtractor::extract(new stdClass()));
    }
}
