<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\HttpResult;
use OCA\ZerkMailShield\Scan\AnyRunClient;
use OCA\ZerkMailShield\Scan\QuotaExceededException;
use OCA\ZerkMailShield\Scan\VirusTotalClient;
use PHPUnit\Framework\TestCase;

class ScannerClientsTest extends TestCase {
	private static function stats(int $malicious, int $suspicious = 0): string {
		return json_encode(['data' => ['attributes' => ['last_analysis_stats' => ['malicious' => $malicious, 'suspicious' => $suspicious, 'harmless' => 60, 'undetected' => 10]]]]);
	}

	public function testVirusTotalUrlLookupAndVerdicts(): void {
		$http = new FakeHttp();
		$http->responses = [new HttpResult(200, self::stats(5)), new HttpResult(200, self::stats(1)), new HttpResult(200, self::stats(0)), new HttpResult(404, '{}')];
		$vt = new VirusTotalClient($http, 'k');
		$this->assertSame(LinkVerdict::MALICIOUS, $vt->lookupUrl('https://bad.example/x')->verdict);
		$this->assertSame(LinkVerdict::SUSPICIOUS, $vt->lookupUrl('https://meh.example/')->verdict);
		$this->assertSame(LinkVerdict::CLEAN, $vt->lookupUrl('https://ok.example/')->verdict);
		$this->assertSame(LinkVerdict::UNKNOWN, $vt->lookupUrl('https://new.example/')->verdict);
		// URL identifier = unpadded base64url of the URL, API key in x-apikey
		$this->assertSame('https://www.virustotal.com/api/v3/urls/' . rtrim(strtr(base64_encode('https://bad.example/x'), '+/', '-_'), '='), $http->calls[0]['url']);
		$this->assertSame('k', $http->calls[0]['headers']['x-apikey']);
	}

	public function testDomainNeedsClearerSignal(): void {
		$http = new FakeHttp();
		$http->responses = [new HttpResult(200, self::stats(1)), new HttpResult(200, self::stats(2)), new HttpResult(200, self::stats(3))];
		$vt = new VirusTotalClient($http, 'k');
		$this->assertSame(LinkVerdict::CLEAN, $vt->lookupDomain('awstrack.me')->verdict, 'one noisy engine on shared infrastructure');
		$this->assertSame(LinkVerdict::SUSPICIOUS, $vt->lookupDomain('meh.example')->verdict);
		$this->assertSame(LinkVerdict::MALICIOUS, $vt->lookupDomain('bad.example')->verdict);
	}

	public function testVirusTotalSubmitAndQuota(): void {
		$http = new FakeHttp();
		$http->responses = [new HttpResult(200, '{"data":{"id":"u-abc-123"}}'), new HttpResult(429, '{}')];
		$vt = new VirusTotalClient($http, 'k');
		$res = $vt->submitUrl('https://new.example/');
		$this->assertSame(LinkVerdict::PENDING, $res->verdict);
		$this->assertSame('u-abc-123', $res->pendingId);
		$this->assertSame(['url' => 'https://new.example/'], $http->calls[0]['body']);
		$this->expectException(QuotaExceededException::class);
		$vt->lookupDomain('x.example');
	}

	public function testAnyRunSubmitAndTask(): void {
		$http = new FakeHttp();
		$http->responses = [
			new HttpResult(200, '{"error":false,"data":{"taskid":"0cf223f2-530e-4a50-b68f-563045268648"}}'),
			new HttpResult(200, '{"data":{"status":"running"}}'),
			new HttpResult(200, '{"data":{"status":"done","analysis":{"scores":{"verdict":{"threatLevel":2,"threatLevelText":"Malicious activity"}}}}}'),
		];
		$ar = new AnyRunClient($http, 'secret', 'owner');
		$sub = $ar->submitUrl('https://x.example/payload');
		$this->assertSame('0cf223f2-530e-4a50-b68f-563045268648', $sub->pendingId);
		$this->assertSame('API-KEY secret', $http->calls[0]['headers']['Authorization']);
		$this->assertSame('url', $http->calls[0]['body']['obj_type']);
		$this->assertSame('owner', $http->calls[0]['body']['opt_privacy_type']);
		$this->assertTrue($http->calls[0]['json']);
		$this->assertSame(LinkVerdict::PENDING, $ar->task($sub->pendingId)->verdict);
		$done = $ar->task($sub->pendingId);
		$this->assertSame(LinkVerdict::MALICIOUS, $done->verdict);
		$this->assertSame('https://app.any.run/tasks/0cf223f2-530e-4a50-b68f-563045268648', $done->permalink);
	}

	public function testAnyRunLookup(): void {
		$http = new FakeHttp();
		$http->responses = [new HttpResult(200, '{"summary":{"threatLevel":1}}'), new HttpResult(200, '{"summary":{"threatLevel":null}}')];
		$ar = new AnyRunClient($http, 'API-KEY already-prefixed');
		$this->assertSame(LinkVerdict::SUSPICIOUS, $ar->lookup('evil.example', true)->verdict);
		$this->assertSame('domainName:"evil.example"', $http->calls[0]['body']['query']);
		$this->assertSame('API-KEY already-prefixed', $http->calls[0]['headers']['Authorization']);
		$this->assertSame(LinkVerdict::UNKNOWN, $ar->lookup('https://x.example/')->verdict);
	}
}
