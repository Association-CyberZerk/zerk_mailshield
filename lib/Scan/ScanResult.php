<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Scan;

use OCA\ZerkMailShield\Analysis\LinkVerdict;

final class ScanResult {
	public function __construct(
		public readonly string $verdict,
		public readonly int $malicious = 0,
		public readonly int $suspicious = 0,
		public readonly int $engines = 0,
		/** opaque id to poll later (VirusTotal analysis id, ANY.RUN task uuid) */
		public readonly ?string $pendingId = null,
		public readonly ?string $permalink = null,
		public readonly string $detail = '',
	) {
	}

	public static function pending(string $id, ?string $permalink = null): self {
		return new self(LinkVerdict::PENDING, pendingId: $id, permalink: $permalink);
	}

	public static function unknown(string $detail = ''): self {
		return new self(LinkVerdict::UNKNOWN, detail: $detail);
	}
}
