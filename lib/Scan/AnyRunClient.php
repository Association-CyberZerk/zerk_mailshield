<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Scan;

use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\HttpException;
use OCA\ZerkMailShield\Http\HttpResult;

/**
 * ANY.RUN: Threat Intelligence Lookup (fast reputation) and interactive sandbox detonation.
 * The API is only available on paid plans; TI Lookup needs its own licence.
 */
class AnyRunClient {
	public const BASE = 'https://api.any.run/v1';

	public function __construct(
		private readonly HttpClient $http,
		private readonly string $apiKey,
		/** public | bylink | owner | byteam */
		private readonly string $privacy = 'bylink',
		private readonly string $baseUrl = self::BASE,
	) {
	}

	public static function taskUrl(string $uuid): string {
		return 'https://app.any.run/tasks/' . rawurlencode($uuid);
	}

	/** TI Lookup on a URL or domain seen in previous sandbox sessions (last 180 days). */
	public function lookup(string $value, bool $isDomain = false): ScanResult {
		$field = $isDomain ? 'domainName' : 'url';
		$res = $this->call('POST', '/intelligence/api/search', [
			'query' => sprintf('%s:"%s"', $field, str_replace('"', '\\"', $value)),
			'startDate' => gmdate('Y-m-d', time() - 180 * 86400),
		], 20);
		$data = $res->json();
		$level = $data['summary']['threatLevel'] ?? null;
		$permalink = 'https://intelligence.any.run/analysis/lookup#' . rawurlencode(json_encode(['query' => $value, 'dateRange' => 180]) ?: '');
		return match ($level) {
			2 => new ScanResult(LinkVerdict::MALICIOUS, 1, 0, 1, null, $permalink, 'ANY.RUN TI: malicious'),
			1 => new ScanResult(LinkVerdict::SUSPICIOUS, 0, 1, 1, null, $permalink, 'ANY.RUN TI: suspicious'),
			0 => new ScanResult(LinkVerdict::CLEAN, 0, 0, 1, null, $permalink, 'ANY.RUN TI: nothing found'),
			default => ScanResult::unknown('Unknown to ANY.RUN TI'),
		};
	}

	/** Detonate a URL in a Windows 10 VM. Returns a pending result with the task uuid. */
	public function submitUrl(string $url, int $timeoutSeconds = 60): ScanResult {
		$res = $this->call('POST', '/analysis', [
			'obj_type' => 'url',
			'obj_url' => $url,
			'env_os' => 'windows',
			'env_version' => '10',
			'env_bitness' => 64,
			'env_type' => 'complete',
			'obj_ext_browser' => 'Google Chrome',
			'opt_network_connect' => true,
			'opt_privacy_type' => $this->privacy,
			'opt_timeout' => max(10, min(600, $timeoutSeconds)),
			'opt_automated_interactivity' => true,
			'user_tags' => 'nextcloud,mailshield',
		], 60);
		$uuid = (string)($res->json()['data']['taskid'] ?? '');
		if ($uuid === '') {
			throw new ScannerException('Unexpected ANY.RUN response to the submission');
		}
		return ScanResult::pending($uuid, self::taskUrl($uuid));
	}

	public function task(string $uuid): ScanResult {
		$res = $this->call('GET', '/analysis/' . rawurlencode($uuid), null, 30);
		$data = $res->json()['data'] ?? [];
		$verdict = $data['analysis']['scores']['verdict'] ?? null;
		$status = strtolower((string)($data['status'] ?? ''));
		if (!is_array($verdict) || ($status !== '' && $status !== 'done' && $status !== 'completed')) {
			return ScanResult::pending($uuid, self::taskUrl($uuid));
		}
		$level = (int)($verdict['threatLevel'] ?? -1);
		$text = (string)($verdict['threatLevelText'] ?? '');
		$mapped = match (true) {
			$level === 2 || stripos($text, 'malicious') !== false => LinkVerdict::MALICIOUS,
			$level === 1 || stripos($text, 'suspicious') !== false => LinkVerdict::SUSPICIOUS,
			default => LinkVerdict::CLEAN,
		};
		return new ScanResult($mapped, $mapped === LinkVerdict::MALICIOUS ? 1 : 0, $mapped === LinkVerdict::SUSPICIOUS ? 1 : 0, 1, null, self::taskUrl($uuid), 'ANY.RUN sandbox: ' . ($text ?: $mapped));
	}

	/**
	 * Account limits, also a cheap way to validate the key.
	 *
	 * @return array<string, mixed>
	 */
	public function limits(): array {
		return $this->call('GET', '/user', null, 20)->json()['data']['limits'] ?? [];
	}

	private function call(string $method, string $path, ?array $json, int $timeout): HttpResult {
		if ($this->apiKey === '') {
			throw new ScannerException('ANY.RUN API key not configured');
		}
		$key = preg_match('/^(api-key|basic)\s/i', $this->apiKey) ? $this->apiKey : 'API-KEY ' . $this->apiKey;
		try {
			$res = $this->http->request($method, rtrim($this->baseUrl, '/') . $path, ['Authorization' => $key, 'Accept' => 'application/json', 'x-anyrun-connector' => 'CyberZerk-Mail-Shield:1.0'], $json, true, $timeout);
		} catch (HttpException $e) {
			throw new ScannerException('ANY.RUN unreachable: ' . $e->getMessage(), 0, $e);
		}
		if ($res->status === 429) {
			throw new QuotaExceededException('ANY.RUN rate limit reached');
		}
		if (!$res->ok()) {
			$data = $res->json();
			$msg = $data['message'] ?? $data['description'] ?? ('HTTP ' . $res->status);
			throw new ScannerException('ANY.RUN error: ' . $msg);
		}
		return $res;
	}
}
