<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<Unsubscription>
 */
class UnsubscriptionMapper extends QBMapper {
	public function __construct(IDBConnection $db) {
		parent::__construct($db, 'zms_unsubs', Unsubscription::class);
	}

	public function findOne(string $listKey, string $alias): ?Unsubscription {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('list_key', $qb->createNamedParameter($listKey)))
			->andWhere($qb->expr()->eq('alias', $qb->createNamedParameter($alias)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/** @return list<Unsubscription> */
	public function findAll(): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())->orderBy('created_at', 'DESC')->setMaxResults(5000);
		return $this->findEntities($qb);
	}

	/** @return array<string, int> list key => time of successful unsubscription */
	public function successfulMap(): array {
		$out = [];
		foreach ($this->findAll() as $u) {
			if (in_array($u->getStatus(), [Unsubscription::STATUS_DONE, Unsubscription::STATUS_SENT], true)) {
				$key = strtolower($u->getListKey());
				$out[$key] = min($out[$key] ?? PHP_INT_MAX, $u->getCreatedAt());
			}
		}
		return $out;
	}

	public function upsert(Unsubscription $u): Unsubscription {
		$existing = $this->findOne($u->getListKey(), $u->getAlias());
		if ($existing === null) {
			return $this->insert($u);
		}
		$existing->setMethod($u->getMethod());
		$existing->setStatus($u->getStatus());
		$existing->setDetail($u->getDetail());
		$existing->setUserId($u->getUserId());
		$existing->setCreatedAt($u->getCreatedAt());
		return $this->update($existing);
	}
}
