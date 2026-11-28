<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

final class ScoringContext {
	/**
	 * @param list<string> $internalDomains our own domains (anyone claiming them must authenticate)
	 * @param list<string> $internalNames display names of colleagues (CEO-fraud detection)
	 * @param list<string> $allowList addresses or domains always trusted
	 * @param list<string> $blockList addresses or domains always rejected
	 * @param array<string, int> $unsubscribed sender address or List-Id => unix time of unsubscription
	 * @param array<string, string> $urlVerdicts normalised URL => LinkVerdict::*
	 * @param array<string, string> $domainVerdicts registrable domain => LinkVerdict::*
	 */
	public function __construct(
		public readonly array $internalDomains = [],
		public readonly array $internalNames = [],
		public readonly array $allowList = [],
		public readonly array $blockList = [],
		public readonly array $unsubscribed = [],
		public readonly array $urlVerdicts = [],
		public readonly array $domainVerdicts = [],
		public readonly int $suspectThreshold = 5,
		public readonly int $spamThreshold = 10,
		public readonly int $now = 0,
		/** @var array<string, string> sha256 => LinkVerdict::* */
		public readonly array $fileVerdicts = [],
	) {
	}

	public function withVerdicts(array $urlVerdicts, array $domainVerdicts, array $fileVerdicts = []): self {
		return new self(
			$this->internalDomains, $this->internalNames, $this->allowList, $this->blockList, $this->unsubscribed,
			$urlVerdicts, $domainVerdicts, $this->suspectThreshold, $this->spamThreshold, $this->now, $fileVerdicts,
		);
	}
}
