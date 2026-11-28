<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/**
 * Per-provider request budget (per minute and per day), persisted in the database so that
 * the background job, occ commands and web requests share the same counters.
 */
class QuotaService {
	private const TABLE = 'zms_quota';

	public function __construct(
		private readonly IDBConnection $db,
	) {
	}

	/**
	 * Try to consume one request. When the per-minute budget is spent and $waitUntil is in
	 * the future, sleeps until the next minute window instead of failing.
	 */
	public function acquire(string $provider, int $perMinute, int $perDay, int $waitUntil = 0): bool {
		while (true) {
			$now = time();
			$row = $this->load($provider);
			$today = gmdate('Y-m-d', $now);
			if ($row['day'] !== $today) {
				$row['day'] = $today;
				$row['day_count'] = 0;
			}
			if ($now - $row['minute_start'] >= 60) {
				$row['minute_start'] = $now;
				$row['minute_count'] = 0;
			}
			if ($perDay > 0 && $row['day_count'] >= $perDay) {
				return false;
			}
			if ($perMinute <= 0 || $row['minute_count'] < $perMinute) {
				$row['minute_count']++;
				$row['day_count']++;
				$this->store($provider, $row);
				return true;
			}
			$wakeAt = $row['minute_start'] + 61;
			if ($wakeAt > $waitUntil) {
				return false;
			}
			sleep(max(1, $wakeAt - $now));
		}
	}

	/** Remaining requests today (null = unlimited). */
	public function remainingToday(string $provider, int $perDay): ?int {
		if ($perDay <= 0) {
			return null;
		}
		$row = $this->load($provider);
		if ($row['day'] !== gmdate('Y-m-d')) {
			return $perDay;
		}
		return max(0, $perDay - $row['day_count']);
	}

	/** Called when the provider answered 429: block the rest of the current minute. */
	public function exhaustMinute(string $provider, int $perMinute): void {
		$row = $this->load($provider);
		$row['minute_start'] = time();
		$row['minute_count'] = max($perMinute, 1);
		$this->store($provider, $row);
	}

	/** @return array{day: string, day_count: int, minute_start: int, minute_count: int, exists: bool} */
	private function load(string $provider): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from(self::TABLE)->where($qb->expr()->eq('provider', $qb->createNamedParameter($provider)));
		$res = $qb->executeQuery();
		$row = $res->fetch();
		$res->closeCursor();
		if ($row === false) {
			return ['day' => '', 'day_count' => 0, 'minute_start' => 0, 'minute_count' => 0, 'exists' => false];
		}
		return [
			'day' => (string)$row['day'],
			'day_count' => (int)$row['day_count'],
			'minute_start' => (int)$row['minute_start'],
			'minute_count' => (int)$row['minute_count'],
			'exists' => true,
		];
	}

	private function store(string $provider, array $row): void {
		$qb = $this->db->getQueryBuilder();
		if ($row['exists']) {
			$qb->update(self::TABLE)
				->set('day', $qb->createNamedParameter($row['day']))
				->set('day_count', $qb->createNamedParameter($row['day_count'], IQueryBuilder::PARAM_INT))
				->set('minute_start', $qb->createNamedParameter($row['minute_start'], IQueryBuilder::PARAM_INT))
				->set('minute_count', $qb->createNamedParameter($row['minute_count'], IQueryBuilder::PARAM_INT))
				->where($qb->expr()->eq('provider', $qb->createNamedParameter($provider)));
			$qb->executeStatement();
			return;
		}
		$qb->insert(self::TABLE)->values([
			'provider' => $qb->createNamedParameter($provider),
			'day' => $qb->createNamedParameter($row['day']),
			'day_count' => $qb->createNamedParameter($row['day_count'], IQueryBuilder::PARAM_INT),
			'minute_start' => $qb->createNamedParameter($row['minute_start'], IQueryBuilder::PARAM_INT),
			'minute_count' => $qb->createNamedParameter($row['minute_count'], IQueryBuilder::PARAM_INT),
		]);
		try {
			$qb->executeStatement();
		} catch (\OCP\DB\Exception $e) {
			if ($e->getReason() !== \OCP\DB\Exception::REASON_UNIQUE_CONSTRAINT_VIOLATION) {
				throw $e;
			}
			$row['exists'] = true;
			$this->store($provider, $row);
		}
	}
}
