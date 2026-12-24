<?php

use PHPUnit\Framework\TestCase;
use LoginLlama\ContextDetector;

final class ContextDetectorTest extends TestCase {
    protected function tearDown(): void {
        ContextDetector::clearContext();
    }

    public function testHasNoContextUntilSet() {
        $this->assertNull(ContextDetector::getContext());
    }

    public function testStoresIpAndUserAgentFromAServerArray() {
        $server = ['REMOTE_ADDR' => '203.0.113.1', 'HTTP_USER_AGENT' => 'Agent/1.0'];

        ContextDetector::setContext($server);
        $context = ContextDetector::getContext();

        $this->assertSame('203.0.113.1', $context->ipAddress);
        $this->assertSame('Agent/1.0', $context->userAgent);
        $this->assertSame('vanilla', $context->framework);
        $this->assertSame($server, $context->rawRequest);
    }

    public function testDefaultsToTheServerGlobal() {
        $original = $_SERVER;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.2';
        $_SERVER['HTTP_USER_AGENT'] = 'Global/2.0';
        try {
            ContextDetector::setContext();
        } finally {
            $_SERVER = $original;
        }

        $this->assertSame('203.0.113.2', ContextDetector::getContext()->ipAddress);
        $this->assertSame('Global/2.0', ContextDetector::getContext()->userAgent);
    }

    public function testDetectsLaravelFromAnInputMethod() {
        $request = new class () {
            public function input($key = null) {
                return null;
            }
            public function header($name) {
                return $name === 'User-Agent' ? 'Laravel/1.0' : null;
            }
            public function ip() {
                return '203.0.113.3';
            }
        };

        ContextDetector::setContext($request);
        $context = ContextDetector::getContext();

        $this->assertSame('laravel', $context->framework);
        $this->assertSame('Laravel/1.0', $context->userAgent);
        $this->assertSame('203.0.113.3', $context->ipAddress);
    }

    public function testUnknownObjectHasNoDetails() {
        ContextDetector::setContext(new stdClass());
        $context = ContextDetector::getContext();

        $this->assertSame('unknown', $context->framework);
        $this->assertNull($context->userAgent);
        $this->assertNull($context->ipAddress);
    }

    public function testClearRemovesTheContext() {
        ContextDetector::setContext(['REMOTE_ADDR' => '203.0.113.4']);

        ContextDetector::clearContext();

        $this->assertNull(ContextDetector::getContext());
    }
}
