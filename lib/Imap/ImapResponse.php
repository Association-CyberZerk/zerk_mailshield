<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Imap;

final class ImapResponse {
	/** @param list<ImapLine> $untagged */
	public function __construct(
		public readonly string $tagLine,
		public readonly array $untagged,
	) {
	}
}
