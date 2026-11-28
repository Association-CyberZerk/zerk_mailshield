<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Db\Scan;
use OCA\ZerkMailShield\Db\ScanMapper;
use OCA\ZerkMailShield\Mail\UrlTools;
use OCA\ZerkMailShield\Scan\AnyRunClient;
use OCA\ZerkMailShield\Scan\QuotaExceededException;
use OCA\ZerkMailShield\Scan\ScannerException;
use OCA\ZerkMailShield\Scan\ScannerFactory;
use OCA\ZerkMailShield\Scan\ScanResult;
use OCA\ZerkMailShield\Scan\VirusTotalClient;
use Psr\Log\LoggerInterface;

/**
 * Reputation of links: cache + quota + VirusTotal + ANY.RUN orchestration.
 */
class LinkScanService {
	private const TTL = [
		LinkVerdict::MALICIOUS => 30 * 86400,
		LinkVerdict::SUSPICIOUS => 3 * 86400,
		LinkVerdict::CLEAN => 7 * 86400,
		LinkVerdict::UNKNOWN => 86400,
	];

	private ?VirusTotalClient $vt = null;
	private ?AnyRunClient $anyRun = null;

	public function __construct(
		private readonly Settings $settings,
		private readonly ScanMapper $scans,
		private readonly QuotaService $quota,
		private readonly ScannerFactory $scanners,
		private readonly LoggerInterface $logger,
	) {
	}

	public function vtEnabled(): bool {
		return $this->settings->hasSecret('vt_api_key');
	}

	public function anyRunMode(): string {
		return $this->settings->hasSecret('anyrun_api_key') ? $this->settings->string('anyrun_mode') : 'off';
	}

	public function urlhausEnabled(): bool {
		return $this->settings->hasSecret('urlhaus_api_key');
	}

	public function scannersEnabled(): bool {
		return $this->vtEnabled() || $this->urlhausEnabled() || in_array($this->anyRunMode(), ['lookup', 'auto'], true);
	}

	private function filesEnabled(): bool {
		return $this->urlhausEnabled() || ($this->vtEnabled() && $this->settings->bool('vt_check_attachments'));
	}

	/**
	 * @param list<string> $urls
	 * @param list<string> $domains
	 * @param list<string> $files SHA-256 of attachments
	 * @return array{urls: array<string, string>, domains: array<string, string>, files: array<string, string>, pending: bool}
	 */
	public function scanTargets(array $urls, array $domains, int $deadline, bool $messageLooksSuspect, array $files = []): array {
		$out = ['urls' => [], 'domains' => [], 'files' => [], 'pending' => false];
		if (!$this->scannersEnabled()) {
			return $out;
		}
		if (!$this->filesEnabled()) {
			$files = [];
		}
		// Attachments first: a known malware file is the strongest signal of all
		foreach ([Scan::KIND_FILE => $files, Scan::KIND_DOMAIN => $domains, Scan::KIND_URL => $urls] as $kind => $values) {
			foreach ($values as $value) {
				$scan = $this->getOrCreate($kind, $value);
				$this->refresh($scan, $deadline, true, $messageLooksSuspect);
				$key = match ($kind) {
					Scan::KIND_URL => 'urls',
					Scan::KIND_FILE => 'files',
					default => 'domains',
				};
				$out[$key][$value] = $scan->getVerdict();
				if (self::isPending($scan)) {
					$out['pending'] = true;
				}
			}
		}
		return $out;
	}

	/** Cached verdicts only (no API call), used when re-rendering. */
	public function cachedVerdicts(array $urls, array $domains, array $files = []): array {
		$out = ['urls' => [], 'domains' => [], 'files' => [], 'pending' => false];
		foreach ($this->scans->findByValues(Scan::KIND_FILE, $files) as $s) {
			$out['files'][$s->getValue()] = $s->getVerdict();
			$out['pending'] = $out['pending'] || self::isPending($s);
		}
		foreach ($this->scans->findByValues(Scan::KIND_URL, $urls) as $s) {
			$out['urls'][$s->getValue()] = $s->getVerdict();
			$out['pending'] = $out['pending'] || self::isPending($s);
		}
		foreach ($this->scans->findByValues(Scan::KIND_DOMAIN, $domains) as $s) {
			$out['domains'][$s->getValue()] = $s->getVerdict();
			$out['pending'] = $out['pending'] || self::isPending($s);
		}
		return $out;
	}

	/**
	 * Manual check from the UI or occ: ignores the cache TTL, may submit to VirusTotal and,
	 * if asked, detonate in the ANY.RUN sandbox.
	 */
	public function checkNow(string $url, bool $sandbox): Scan {
		$normalized = UrlTools::normalize($url);
		if ($normalized === null) {
			throw new ScannerException('Invalid URL (http or https only)');
		}
		$scan = $this->getOrCreate(Scan::KIND_URL, $normalized);
		$scan->setVtCheckedAt(0);
		$scan->setArCheckedAt(0);
		$this->refresh($scan, time() + 20, true, false, true);
		if ($sandbox) {
			$this->submitSandbox($scan);
		}
		return $scan;
	}

	public function submitSandbox(Scan $scan): void {
		if (!$this->settings->hasSecret('anyrun_api_key') || $this->anyRunMode() === 'off') {
			throw new ScannerException('ANY.RUN is not configured');
		}
		if ($scan->getKind() !== Scan::KIND_URL) {
			throw new ScannerException('Only URLs can be detonated in the sandbox');
		}
		if (!$this->quota->acquire('anyrun_sandbox', 0, $this->settings->int('anyrun_daily_quota'))) {
			throw new QuotaExceededException('Daily ANY.RUN sandbox quota reached');
		}
		$result = $this->anyRun()->submitUrl($scan->getValue(), $this->settings->int('anyrun_timeout'));
		$scan->setArPending($result->pendingId);
		$scan->setArPermalink($result->permalink);
		$scan->setArCheckedAt(time());
		$this->combine($scan);
		$this->scans->update($scan);
	}

	/** Poll running ANY.RUN tasks. @return int number of tasks finished */
	public function pollSandbox(int $limit, int $deadline): int {
		if (!$this->settings->hasSecret('anyrun_api_key')) {
			return 0;
		}
		$done = 0;
		foreach ($this->scans->pendingAnyRun($limit) as $scan) {
			if (time() >= $deadline) {
				break;
			}
			// A sandbox run takes at least the configured timeout: do not poll too early
			if (time() - $scan->getArCheckedAt() < 60) {
				continue;
			}
			try {
				$result = $this->anyRun()->task((string)$scan->getArPending());
				$scan->setArCheckedAt(time());
				if ($result->verdict !== LinkVerdict::PENDING) {
					$scan->setArPending(null);
					$scan->setArVerdict($result->verdict);
					$scan->setArPermalink($result->permalink);
					$scan->setDetail(mb_substr($result->detail, 0, 500));
					$done++;
				} elseif (time() - $scan->getCreatedAt() > 6 * 3600) {
					$scan->setArPending(null); // give up on stuck tasks
				}
				$this->combine($scan);
				$this->scans->update($scan);
			} catch (ScannerException $e) {
				$this->logger->warning('ANY.RUN poll failed: ' . $e->getMessage());
				$scan->setArCheckedAt(time());
				$this->scans->update($scan);
			}
		}
		return $done;
	}

	public static function isPending(Scan $scan): bool {
		return $scan->getVerdict() === LinkVerdict::PENDING || $scan->getVtPending() !== null || $scan->getArPending() !== null;
	}

	private function getOrCreate(string $kind, string $value): Scan {
		$scan = $this->scans->findByValue($kind, $value);
		$now = time();
		if ($scan !== null) {
			if ($now - $scan->getLastSeenAt() > 3600) {
				$scan->setLastSeenAt($now);
				$this->scans->update($scan);
			}
			return $scan;
		}
		$scan = new Scan();
		$scan->setKind($kind);
		$scan->setValue($value);
		$scan->setValueHash(Scan::hashOf($value));
		$scan->setDomain(match ($kind) {
			Scan::KIND_DOMAIN => $value,
			Scan::KIND_FILE => null,
			default => UrlTools::registrableDomain(UrlTools::host($value)),
		});
		$scan->setVerdict(LinkVerdict::PENDING);
		$scan->setCreatedAt($now);
		$scan->setLastSeenAt($now);
		try {
			return $this->scans->insert($scan);
		} catch (\OCP\DB\Exception $e) {
			// concurrent insert
			return $this->scans->findByValue($kind, $value) ?? throw $e;
		}
	}

	private function fresh(Scan $scan): bool {
		if (self::isPending($scan)) {
			return false;
		}
		$checked = max($scan->getVtCheckedAt(), $scan->getArCheckedAt(), $scan->getUhCheckedAt());
		$ttl = self::TTL[$scan->getVerdict()] ?? 0;
		if ($scan->getKind() === Scan::KIND_DOMAIN) {
			$ttl *= 2;
		}
		return $checked > 0 && time() - $checked < $ttl;
	}

	private function refresh(Scan $scan, int $deadline, bool $allowSubmit, bool $messageLooksSuspect, bool $manual = false): void {
		if (!$manual && $this->fresh($scan)) {
			return;
		}
		$changed = false;
		$isUrl = $scan->getKind() === Scan::KIND_URL;
		$isFile = $scan->getKind() === Scan::KIND_FILE;
		$waitUntil = $manual ? 0 : $deadline - 5;

		// URLhaus (free, checked first to spare the VirusTotal quota)
		if ($this->urlhausEnabled()) {
			$stale = time() - $scan->getUhCheckedAt() > (self::TTL[$scan->getUhVerdict() ?? ''] ?? 0);
			if ($manual || $stale) {
				try {
					if ($this->quota->acquire('urlhaus', 60, 0, $waitUntil)) {
						$uh = $this->scanners->urlhaus();
						$res = match ($scan->getKind()) {
							Scan::KIND_FILE => $uh->lookupPayload($scan->getValue()),
							Scan::KIND_DOMAIN => $uh->lookupHost($scan->getValue()),
							default => $uh->lookupUrl($scan->getValue()),
						};
						$scan->setUhVerdict($res->verdict);
						$scan->setUhCheckedAt(time());
						if ($res->verdict !== LinkVerdict::UNKNOWN) {
							$scan->setDetail(mb_substr($res->detail, 0, 500));
						}
						$changed = true;
					}
				} catch (QuotaExceededException) {
					$this->quota->exhaustMinute('urlhaus', 60);
				} catch (ScannerException $e) {
					$this->logger->warning('URLhaus: ' . $e->getMessage());
					$scan->setUhVerdict($scan->getUhVerdict() ?? LinkVerdict::UNKNOWN);
					$scan->setUhCheckedAt(time());
					$changed = true;
				}
			}
		}
		$knownBad = $scan->getUhVerdict() === LinkVerdict::MALICIOUS;

		// VirusTotal
		if ($this->vtEnabled() && !($knownBad && !$manual) && (!$isFile || $this->settings->bool('vt_check_attachments'))) {
			$perMin = $this->settings->int('vt_rate_per_minute');
			$perDay = $this->settings->int('vt_daily_quota');
			try {
				if ($scan->getVtPending() !== null) {
					if ($this->quota->acquire('virustotal', $perMin, $perDay, $waitUntil)) {
						$res = $this->vt()->analysis($scan->getVtPending());
						if ($res->verdict !== LinkVerdict::PENDING) {
							$this->applyVt($scan, $res);
						} elseif (time() - $scan->getVtCheckedAt() > 3600) {
							$scan->setVtPending(null); // analysis lost
							$scan->setVtVerdict(LinkVerdict::UNKNOWN);
						}
						$changed = true;
					}
				} elseif ($manual || !$this->vtFresh($scan)) {
					if ($this->quota->acquire('virustotal', $perMin, $perDay, $waitUntil)) {
						$res = match (true) {
							$isFile => $this->vt()->lookupFile($scan->getValue()),
							$isUrl => $this->vt()->lookupUrl($scan->getValue()),
							default => $this->vt()->lookupDomain($scan->getValue()),
						};
						$this->applyVt($scan, $res);
						$changed = true;
						$canSubmit = $isUrl && $allowSubmit && $res->verdict === LinkVerdict::UNKNOWN
							&& $this->settings->bool('vt_submit_unknown') && !$scan->getIsPrivate()
							&& !UrlTools::hasSensitiveQuery($scan->getValue(), $this->settings->list('internal_domains'));
						if ($canSubmit && $this->quota->acquire('virustotal', $perMin, $perDay, $waitUntil)) {
							$sub = $this->vt()->submitUrl($scan->getValue());
							$scan->setVtPending($sub->pendingId);
						}
					}
				}
			} catch (QuotaExceededException) {
				$this->quota->exhaustMinute('virustotal', $perMin);
			} catch (ScannerException $e) {
				// Error (bad key, network…): record it as "unknown" instead of leaving the link
				// pending forever; it is retried when the "unknown" cache entry expires.
				$this->logger->warning('VirusTotal: ' . $e->getMessage());
				$scan->setDetail(mb_substr('VirusTotal error: ' . $e->getMessage(), 0, 500));
				$scan->setVtPending(null);
				$scan->setVtVerdict($scan->getVtVerdict() ?? LinkVerdict::UNKNOWN);
				$scan->setVtCheckedAt(time());
				$changed = true;
			}
		}

		// ANY.RUN
		$mode = $this->anyRunMode();
		if (!$isFile && in_array($mode, ['lookup', 'auto'], true) && $scan->getArPending() === null) {
			$vtVerdict = $scan->getVtVerdict();
			$needed = $manual || !$this->vtEnabled() || in_array($vtVerdict, [null, LinkVerdict::UNKNOWN, LinkVerdict::SUSPICIOUS], true);
			$stale = time() - $scan->getArCheckedAt() > (self::TTL[$scan->getArVerdict() ?? ''] ?? 0);
			if ($needed && ($stale || $manual)) {
				try {
					if ($this->quota->acquire('anyrun_lookup', 10, $this->settings->int('anyrun_daily_quota') * 10, $waitUntil)) {
						$res = $this->anyRun()->lookup($scan->getValue(), !$isUrl);
						$scan->setArVerdict($res->verdict);
						$scan->setArCheckedAt(time());
						$scan->setArPermalink($res->permalink);
						$changed = true;
					}
				} catch (QuotaExceededException) {
					$this->quota->exhaustMinute('anyrun_lookup', 10);
				} catch (ScannerException $e) {
					$this->logger->info('ANY.RUN lookup: ' . $e->getMessage());
					$scan->setDetail(mb_substr('ANY.RUN error: ' . $e->getMessage(), 0, 500));
					$scan->setArVerdict($scan->getArVerdict() ?? LinkVerdict::UNKNOWN);
					$scan->setArCheckedAt(time());
					$changed = true;
				}
			}
			// Automatic detonation, only for links of messages that already look fishy
			$this->combine($scan);
			$current = $scan->getVerdict();
			if ($mode === 'auto' && $isUrl && !$manual && $messageLooksSuspect && !$scan->getIsPrivate()
				&& in_array($current, [LinkVerdict::UNKNOWN, LinkVerdict::SUSPICIOUS, LinkVerdict::PENDING], true)
				&& $scan->getVtPending() === null
				&& !str_starts_with((string)$scan->getArPermalink(), 'https://app.any.run/')) {
				try {
					$this->submitSandbox($scan);
					return;
				} catch (ScannerException $e) {
					$this->logger->info('ANY.RUN sandbox: ' . $e->getMessage());
				}
			}
		}

		if ($changed || $manual) {
			$this->combine($scan);
			$this->scans->update($scan);
		}
	}

	private function vtFresh(Scan $scan): bool {
		$ttl = self::TTL[$scan->getVtVerdict() ?? ''] ?? 0;
		return $scan->getVtCheckedAt() > 0 && time() - $scan->getVtCheckedAt() < $ttl;
	}

	private function applyVt(Scan $scan, ScanResult $res): void {
		$scan->setVtVerdict($res->verdict);
		$scan->setVtMalicious($res->malicious);
		$scan->setVtEngines($res->engines);
		$scan->setVtCheckedAt(time());
		$scan->setVtPending(null);
		if ($res->detail !== '') {
			$scan->setDetail(mb_substr($res->detail, 0, 500));
		}
	}

	/** Final verdict = worst definitive result; PENDING only while nothing is known yet. */
	private function combine(Scan $scan): void {
		$known = array_filter([$scan->getVtVerdict(), $scan->getArVerdict(), $scan->getUhVerdict()], static fn ($v) => $v !== null && $v !== LinkVerdict::PENDING);
		$definitive = array_filter($known, static fn ($v) => $v !== LinkVerdict::UNKNOWN);
		if ($definitive !== []) {
			$scan->setVerdict(LinkVerdict::worst(...array_values($definitive)));
		} elseif ($scan->getVtPending() !== null || $scan->getArPending() !== null) {
			$scan->setVerdict(LinkVerdict::PENDING);
		} elseif ($known !== []) {
			$scan->setVerdict(LinkVerdict::UNKNOWN);
		}
		// else: still PENDING (waiting for quota)
	}

	private function vt(): VirusTotalClient {
		return $this->vt ??= $this->scanners->virusTotal();
	}

	private function anyRun(): AnyRunClient {
		return $this->anyRun ??= $this->scanners->anyRun();
	}
}
