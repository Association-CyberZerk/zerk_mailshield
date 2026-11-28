<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\HttpResult;

class FakeHttp implements HttpClient {
	/** @var list<array> */
	public array $calls = [];
	/** @var list<HttpResult> */
	public array $responses = [];

	public function request(string $method, string $url, array $headers = [], string|array|null $body = null, bool $json = false, int $timeout = 20): HttpResult {
		$this->calls[] = compact('method', 'url', 'headers', 'body', 'json');
		return array_shift($this->responses) ?? new HttpResult(500, '{}');
	}
}
