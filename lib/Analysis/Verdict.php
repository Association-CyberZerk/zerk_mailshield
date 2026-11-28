<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

final class Verdict {
	public const CLEAN = 'clean';
	public const SUSPECT = 'suspect';
	public const SPAM = 'spam';
	public const DANGEROUS = 'dangerous';

	/** Ordering used to decide whether a re-scan escalates a message. */
	public static function rank(string $verdict): int {
		return match ($verdict) {
			self::DANGEROUS => 3,
			self::SPAM => 2,
			self::SUSPECT => 1,
			default => 0,
		};
	}

	public static function goesToQuarantine(string $verdict): bool {
		return $verdict === self::SPAM || $verdict === self::DANGEROUS;
	}
}
