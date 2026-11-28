<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\Link;
use OCA\ZerkMailShield\Mail\ParsedMessage;

final class Analysis {
	/**
	 * @param list<Link> $links
	 * @param list<string> $recipients matched aliases
	 * @param list<string> $scanUrls full URLs worth a reputation lookup, most suspicious first
	 * @param list<string> $scanDomains registrable domains worth a reputation lookup
	 * @param list<string> $privateUrls URLs never submitted to third parties
	 */
	public function __construct(
		public readonly ParsedMessage $message,
		public readonly array $links,
		public readonly AuthResults $auth,
		public readonly UnsubscribeInfo $unsubscribe,
		public readonly array $recipients,
		public readonly ?DmarcReport $dmarc,
		public readonly array $scanUrls,
		public readonly array $scanDomains,
		public readonly array $privateUrls,
		/** @var list<array{host: string, url: string}> */
		public readonly array $trackers = [],
		/** @var list<array{name: string, sha256: string, size: int, type: string}> attachments worth a hash lookup */
		public readonly array $files = [],
	) {
	}
}
