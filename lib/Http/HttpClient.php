<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Http;

/**
 * Tiny HTTP abstraction so the scanners can be unit-tested and so we can rely on
 * Nextcloud's client (proxy settings, SSRF protection against local addresses) in production.
 */
interface HttpClient {
	/**
	 * @param array<string, string> $headers
	 * @param string|array|null $body string = raw body, array = form fields (or JSON when $json is true)
	 */
	public function request(string $method, string $url, array $headers = [], string|array|null $body = null, bool $json = false, int $timeout = 20): HttpResult;
}
