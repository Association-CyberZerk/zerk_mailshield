<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

final class LinkVerdict {
	public const MALICIOUS = 'malicious';
	public const SUSPICIOUS = 'suspicious';
	public const CLEAN = 'clean';
	/** Known to nobody (yet) */
	public const UNKNOWN = 'unknown';
	/** Waiting for an analysis or for API quota */
	public const PENDING = 'pending';
	/** Deliberately not scanned (allow-listed domain, private link…) */
	public const SKIPPED = 'skipped';

	public static function rank(string $v): int {
		return match ($v) {
			self::MALICIOUS => 4,
			self::SUSPICIOUS => 3,
			self::PENDING => 2,
			self::UNKNOWN => 1,
			default => 0,
		};
	}

	public static function worst(string ...$verdicts): string {
		$worst = self::CLEAN;
		foreach ($verdicts as $v) {
			if (self::rank($v) > self::rank($worst)) {
				$worst = $v;
			}
		}
		return $worst;
	}
}
