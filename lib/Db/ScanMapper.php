<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<Scan>
 */
class ScanMapper extends QBMapper {
	public function __construct(IDBConnection $db) {
		parent::__construct($db, 'zms_scans', Scan::class);
	}

	public function find(int $id): Scan {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, IQueryBuilder::PARAM_INT)));
		return $this->findEntity($qb);
	}

	public function findByValue(string $kind, string $value): ?Scan {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('kind', $qb->createNamedParameter($kind)))
			->andWhere($qb->expr()->eq('value_hash', $qb->createNamedParameter(Scan::hashOf($value))));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/**
	 * @param list<string> $values
	 * @return list<Scan>
	 */
	public function findByValues(string $kind, array $values): array {
		if ($values === []) {
			return [];
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('kind', $qb->createNamedParameter($kind)))
			->andWhere($qb->expr()->in('value_hash', $qb->createNamedParameter(array_map([Scan::class, 'hashOf'], $values), IQueryBuilder::PARAM_STR_ARRAY)));
		return $this->findEntities($qb);
	}

	/** @return list<Scan> */
	public function recent(int $limit, ?string $verdict = null, ?string $search = null): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName());
		if ($verdict !== null && $verdict !== '') {
			$qb->where($qb->expr()->eq('verdict', $qb->createNamedParameter($verdict)));
		}
		if ($search !== null && $search !== '') {
			$qb->andWhere($qb->expr()->iLike('domain', $qb->createNamedParameter('%' . $this->db->escapeLikeParameter(mb_strtolower($search)) . '%')));
		}
		$qb->orderBy('last_seen_at', 'DESC')->setMaxResults(min(500, $limit));
		return $this->findEntities($qb);
	}

	/** @return list<Scan> */
	public function pendingAnyRun(int $limit): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->isNotNull('ar_pending'))
			->orderBy('ar_checked_at', 'ASC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}

	public function deleteUnusedSince(int $timestamp): int {
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->lt('last_seen_at', $qb->createNamedParameter($timestamp, IQueryBuilder::PARAM_INT)));
		return $qb->executeStatement();
	}
}
