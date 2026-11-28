<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Scan;

use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\HttpException;
use OCA\ZerkMailShield\Http\HttpResult;

/**
 * URLhaus (abuse.ch): database of URLs distributing malware, and of the files they serve.
 * Free, requires a personal Auth-Key from https://auth.abuse.ch/.
 * Being listed is a strong signal (malicious); "no_results" says nothing (unknown).
 */
class UrlhausClient {
	public const BASE = 'https://urlhaus-api.abuse.ch/v1';

	public function __construct(
		private readonly HttpClient $http,
		private readonly string $authKey,
		private readonly string $baseUrl = self::BASE,
	) {
	}

	public function lookupUrl(string $url): ScanResult {
		$data = $this->call('/url/', ['url' => $url]);
		if (($data['query_status'] ?? '') !== 'ok') {
			return ScanResult::unknown('Not listed by URLhaus');
		}
		$online = ($data['url_status'] ?? '') === 'online';
		$threat = (string)($data['threat'] ?? 'malware');
		return new ScanResult(
			$online ? LinkVerdict::MALICIOUS : LinkVerdict::SUSPICIOUS, $online ? 1 : 0, $online ? 0 : 1, 1, null,
			(string)($data['urlhaus_reference'] ?? ''),
			sprintf('URLhaus: %s (%s)', $threat, $online ? 'online' : 'offline'),
		);
	}

	public function lookupHost(string $host): ScanResult {
		$data = $this->call('/host/', ['host' => $host]);
		if (($data['query_status'] ?? '') !== 'ok') {
			return ScanResult::unknown('Not listed by URLhaus');
		}
		$online = 0;
		foreach ($data['urls'] ?? [] as $u) {
			if (($u['url_status'] ?? '') === 'online') {
				$online++;
			}
		}
		// A domain that served malware in the past (all offline) is only suspicious
		return new ScanResult(
			$online > 0 ? LinkVerdict::MALICIOUS : LinkVerdict::SUSPICIOUS, $online, 0, 1, null,
			(string)($data['urlhaus_reference'] ?? ''),
			sprintf('URLhaus: %d malicious URL(s) online out of %s known', $online, (string)($data['url_count'] ?? '?')),
		);
	}

	public function lookupPayload(string $sha256): ScanResult {
		$data = $this->call('/payload/', ['sha256_hash' => $sha256]);
		if (($data['query_status'] ?? '') !== 'ok') {
			return ScanResult::unknown('File not listed by URLhaus');
		}
		$signature = (string)($data['signature'] ?? '');
		return new ScanResult(LinkVerdict::MALICIOUS, 1, 0, 1, null, null, 'URLhaus: known malware file' . ($signature !== '' ? ' (' . $signature . ')' : ''));
	}

	private function call(string $path, array $form): array {
		if ($this->authKey === '') {
			throw new ScannerException('URLhaus Auth-Key not configured');
		}
		try {
			$res = $this->http->request('POST', rtrim($this->baseUrl, '/') . $path, ['Auth-Key' => $this->authKey, 'Accept' => 'application/json'], $form, false, 15);
		} catch (HttpException $e) {
			throw new ScannerException('URLhaus unreachable: ' . $e->getMessage(), 0, $e);
		}
		if ($res->status === 401 || $res->status === 403) {
			throw new ScannerException('URLhaus Auth-Key refused (' . $res->status . ')');
		}
		if ($res->status === 429) {
			throw new QuotaExceededException('URLhaus rate limit reached');
		}
		if (!$res->ok()) {
			throw new ScannerException('URLhaus error: HTTP ' . $res->status);
		}
		$data = $res->json();
		if (in_array($data['query_status'] ?? '', ['invalid_url', 'invalid_host', 'invalid_sha256'], true)) {
			return ['query_status' => 'no_results'];
		}
		return $data;
	}
}
