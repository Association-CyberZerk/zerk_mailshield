<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

final class ScoreResult {
	public int $score = 0;
	public bool $dangerous = false;
	public string $verdict = Verdict::CLEAN;
	/** @var list<array{code: string, points: int, params: list<string>}> */
	public array $reasons = [];

	/** @param list<string|int|float> $params values inserted into the reason's text */
	public function add(string $code, int $points, array $params = [], bool $dangerous = false): void {
		$this->reasons[] = ['code' => $code, 'points' => $points, 'params' => array_map('strval', $params)];
		$this->score += $points;
		$this->dangerous = $this->dangerous || $dangerous;
	}

	public function has(string $code): bool {
		return in_array($code, array_column($this->reasons, 'code'), true);
	}

	public function finalize(int $suspectThreshold, int $spamThreshold): void {
		usort($this->reasons, static fn ($a, $b) => $b['points'] <=> $a['points']);
		$this->verdict = match (true) {
			$this->dangerous => Verdict::DANGEROUS,
			$this->score >= $spamThreshold => Verdict::SPAM,
			$this->score >= $suspectThreshold => Verdict::SUSPECT,
			default => Verdict::CLEAN,
		};
	}
}
