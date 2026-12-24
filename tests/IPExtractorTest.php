<?php

use PHPUnit\Framework\TestCase;
use LoginLlama\IPExtractor;

final class IPExtractorTest extends TestCase {
    private function server(array $headers, ?string $remote = '9.9.9.9'): array {
        $server = ['REMOTE_ADDR' => $remote];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }
        return $server;
    }

    public function testForwardedForSkipsPrivateAddresses() {
        $server = $this->server(['X-Forwarded-For' => '10.0.0.1, 192.168.1.5, 203.0.113.7, 198.51.100.2']);

        $this->assertSame('203.0.113.7', IPExtractor::extract($server));
    }

    public function testForwardedForBeatsEveryOtherHeader() {
        $server = $this->server([
            'X-Forwarded-For' => '203.0.113.1',
            'CF-Connecting-IP' => '203.0.113.2',
            'X-Real-IP' => '203.0.113.3',
            'True-Client-IP' => '203.0.113.4',
        ]);

        $this->assertSame('203.0.113.1', IPExtractor::extract($server));
    }

    public function testCloudflareHeaderComesBeforeRealIp() {
        $server = $this->server(['CF-Connecting-IP' => '203.0.113.2', 'X-Real-IP' => '203.0.113.3']);

        $this->assertSame('203.0.113.2', IPExtractor::extract($server));
    }

    public function testRealIpComesBeforeTrueClientIp() {
        $server = $this->server(['X-Real-IP' => '203.0.113.3', 'True-Client-IP' => '203.0.113.4']);

        $this->assertSame('203.0.113.3', IPExtractor::extract($server));
    }

    public function testTrueClientIpComesBeforeTheDirectAddress() {
        $server = $this->server(['True-Client-IP' => '203.0.113.4']);

        $this->assertSame('203.0.113.4', IPExtractor::extract($server));
    }

    public function testFallsBackToTheDirectAddress() {
        $this->assertSame('9.9.9.9', IPExtractor::extract($this->server([])));
    }

    public function testIgnoresPrivateAndInvalidHeaderValues() {
        $server = $this->server([
            'X-Forwarded-For' => '10.0.0.1, not-an-ip',
            'CF-Connecting-IP' => '172.16.0.1',
            'X-Real-IP' => '999.1.1.1',
            'True-Client-IP' => '::1',
        ]);

        $this->assertSame('9.9.9.9', IPExtractor::extract($server));
    }

    public function testAcceptsPublicIpv6() {
        $server = $this->server(['X-Forwarded-For' => 'fe80::1, 2001:db8::1']);

        $this->assertSame('2001:db8::1', IPExtractor::extract($server));
    }

    public function testReturnsNullWithNoAddressAtAll() {
        $this->assertNull(IPExtractor::extract($this->server([], null)));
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

    public function testReadsALaravelStyleRequest() {
        $request = new class () {
            public function header($name) {
                return $name === 'X-Real-IP' ? '203.0.113.9' : null;
            }
            public function ip() {
                return '9.9.9.9';
            }
        };

        $this->assertSame('203.0.113.9', IPExtractor::extract($request));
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
