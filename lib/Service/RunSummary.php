<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Db\Message;

final class RunSummary {
	public int $processed = 0;
	/** @var array<string, int> */
	public array $verdicts = [];
	public int $dmarc = 0;
	public int $newsletters = 0;
	public int $escalated = 0;
	public int $sandboxDone = 0;
	public int $failed = 0;
	public int $ignored = 0;
	public bool $truncated = false;
	public bool $dryRun = false;
	public ?string $skipped = null;
	public ?string $error = null;
	public int $startedAt;

	public function __construct() {
		$this->startedAt = time();
	}

	public function count(Message $m): void {
		$this->processed++;
		if ($m->getDmarcKind() !== null) {
			$this->dmarc++;
			return;
		}
		$this->verdicts[$m->getVerdict()] = ($this->verdicts[$m->getVerdict()] ?? 0) + 1;
		if ($m->getIsNewsletter()) {
			$this->newsletters++;
		}
	}

	public function toArray(): array {
		return [
			'processed' => $this->processed,
			'verdicts' => $this->verdicts,
			'dmarc' => $this->dmarc,
			'newsletters' => $this->newsletters,
			'escalated' => $this->escalated,
			'sandboxDone' => $this->sandboxDone,
			'failed' => $this->failed,
			'ignored' => $this->ignored,
			'truncated' => $this->truncated,
			'dryRun' => $this->dryRun,
			'skipped' => $this->skipped,
			'error' => $this->error,
			'startedAt' => $this->startedAt,
			'duration' => time() - $this->startedAt,
		];
	}
}
