<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Scan;

use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\HttpException;
use OCA\ZerkMailShield\Http\HttpResult;

/**
 * VirusTotal API v3 — URL and domain reputation.
 * https://docs.virustotal.com/reference/url-info
 */
class VirusTotalClient {
	public const BASE = 'https://www.virustotal.com/api/v3';

	public function __construct(
		private readonly HttpClient $http,
		private readonly string $apiKey,
		/** engines flagging "malicious" needed for a malicious verdict */
		private readonly int $maliciousThreshold = 2,
		private readonly string $baseUrl = self::BASE,
	) {
	}

	public static function urlId(string $url): string {
		return rtrim(strtr(base64_encode($url), '+/', '-_'), '=');
	}

	public static function guiUrl(string $url): string {
		return 'https://www.virustotal.com/gui/url/' . hash('sha256', $url);
	}

	/** Reputation of a URL already known to VirusTotal; UNKNOWN when never seen. */
	public function lookupUrl(string $url): ScanResult {
		$res = $this->call('GET', '/urls/' . self::urlId($url));
		if ($res->status === 404) {
			return ScanResult::unknown('Never analysed by VirusTotal');
		}
		$attr = $res->json()['data']['attributes'] ?? [];
		return $this->fromStats($attr['last_analysis_stats'] ?? [], self::guiUrl($url), (int)($attr['reputation'] ?? 0));
	}

	/**
	 * Ask VirusTotal to analyse a URL. Warning: the URL becomes visible to the VirusTotal
	 * community, so callers must not submit URLs carrying personal tokens.
	 */
	public function submitUrl(string $url): ScanResult {
		$res = $this->call('POST', '/urls', ['url' => $url]);
		$id = (string)($res->json()['data']['id'] ?? '');
		if ($id === '') {
			throw new ScannerException('Unexpected VirusTotal response to the submission');
		}
		return ScanResult::pending($id, self::guiUrl($url));
	}

	public function analysis(string $analysisId): ScanResult {
		$res = $this->call('GET', '/analyses/' . rawurlencode($analysisId));
		$attr = $res->json()['data']['attributes'] ?? [];
		if (($attr['status'] ?? '') !== 'completed') {
			return ScanResult::pending($analysisId);
		}
		return $this->fromStats($attr['stats'] ?? [], null, 0);
	}

	/** Reputation of a file by its SHA-256 (the file itself is never uploaded). */
	public function lookupFile(string $sha256): ScanResult {
		$res = $this->call('GET', '/files/' . rawurlencode($sha256));
		if ($res->status === 404) {
			return ScanResult::unknown('File unknown to VirusTotal');
		}
		$attr = $res->json()['data']['attributes'] ?? [];
		return $this->fromStats($attr['last_analysis_stats'] ?? [], 'https://www.virustotal.com/gui/file/' . rawurlencode($sha256), (int)($attr['reputation'] ?? 0));
	}

	public function lookupDomain(string $domain): ScanResult {
		$res = $this->call('GET', '/domains/' . rawurlencode($domain));
		if ($res->status === 404) {
			return ScanResult::unknown('Domain unknown to VirusTotal');
		}
		$attr = $res->json()['data']['attributes'] ?? [];
		// A domain hosting one bad URL is not necessarily bad: require a stronger signal
		return $this->fromStats($attr['last_analysis_stats'] ?? [], 'https://www.virustotal.com/gui/domain/' . rawurlencode($domain), (int)($attr['reputation'] ?? 0), 1, true);
	}

	private function fromStats(array $stats, ?string $permalink, int $reputation, int $extraThreshold = 0, bool $isDomain = false): ScanResult {
		$malicious = (int)($stats['malicious'] ?? 0);
		$suspicious = (int)($stats['suspicious'] ?? 0);
		$engines = $malicious + $suspicious + (int)($stats['harmless'] ?? 0) + (int)($stats['undetected'] ?? 0);
		if ($engines === 0) {
			return new ScanResult(LinkVerdict::UNKNOWN, 0, 0, 0, null, $permalink, 'Not analysed by any engine yet');
		}
		$threshold = $this->maliciousThreshold + $extraThreshold;
		if ($malicious >= $threshold) {
			$verdict = LinkVerdict::MALICIOUS;
		} elseif ($isDomain
			// Shared infrastructure (trackers, CDNs) often has one noisy engine: need a clearer signal
			? ($malicious >= 2 || $suspicious >= 3 || $reputation <= -20)
			: ($malicious >= 1 || $suspicious >= 2 || $reputation <= -20)) {
			$verdict = LinkVerdict::SUSPICIOUS;
		} else {
			$verdict = LinkVerdict::CLEAN;
		}
		return new ScanResult($verdict, $malicious, $suspicious, $engines, null, $permalink, sprintf('%d/%d engines', $malicious, $engines));
	}

	private function call(string $method, string $path, ?array $form = null): HttpResult {
		if ($this->apiKey === '') {
			throw new ScannerException('VirusTotal API key not configured');
		}
		try {
			$res = $this->http->request($method, rtrim($this->baseUrl, '/') . $path, ['x-apikey' => $this->apiKey, 'Accept' => 'application/json'], $form);
		} catch (HttpException $e) {
			throw new ScannerException('VirusTotal unreachable: ' . $e->getMessage(), 0, $e);
		}
		if ($res->status === 429) {
			throw new QuotaExceededException('VirusTotal quota reached');
		}
		if ($res->status === 401 || $res->status === 403) {
			throw new ScannerException('VirusTotal API key refused (' . $res->status . ')');
		}
		if (!$res->ok() && $res->status !== 404) {
			$msg = $res->json()['error']['message'] ?? ('HTTP ' . $res->status);
			throw new ScannerException('VirusTotal error: ' . $msg);
		}
		return $res;
	}
}
