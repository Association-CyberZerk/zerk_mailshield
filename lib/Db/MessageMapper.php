<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<Message>
 */
class MessageMapper extends QBMapper {
	public const RCPT_TABLE = 'zms_msg_rcpt';

	public function __construct(IDBConnection $db) {
		parent::__construct($db, 'zms_messages', Message::class);
	}

	public function find(int $id): Message {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, IQueryBuilder::PARAM_INT)));
		return $this->findEntity($qb);
	}

	public function findBySource(int $uidValidity, int $srcUid): ?Message {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid_validity', $qb->createNamedParameter($uidValidity, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('src_uid', $qb->createNamedParameter($srcUid, IQueryBuilder::PARAM_INT)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/**
	 * @param list<string>|null $aliases null = no restriction (admin)
	 * @param array{verdict?: string, search?: string, newsletter?: bool, alias?: string, folder?: string} $filters
	 * @return list<Message>
	 */
	public function search(?array $aliases, array $filters, int $limit = 50, int $offset = 0): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('m.*')->from($this->getTableName(), 'm');
		$this->applyFilters($qb, $aliases, $filters);
		$qb->orderBy('m.processed_at', 'DESC')->addOrderBy('m.id', 'DESC')
			->setMaxResults(min(200, max(1, $limit)))
			->setFirstResult(max(0, $offset));
		return $this->findEntities($qb);
	}

	public function count(?array $aliases, array $filters): int {
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('m.id', 'n'))->from($this->getTableName(), 'm');
		$this->applyFilters($qb, $aliases, $filters);
		$res = $qb->executeQuery();
		$n = (int)$res->fetchOne();
		$res->closeCursor();
		return $n;
	}

	/** @return array<string, int> verdict => count */
	public function countByVerdict(?array $aliases, int $since): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('m.verdict')->selectAlias($qb->func()->count('m.id'), 'n')
			->from($this->getTableName(), 'm')
			->where($qb->expr()->gte('m.processed_at', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->groupBy('m.verdict');
		$this->applyFilters($qb, $aliases, []);
		$res = $qb->executeQuery();
		$out = [];
		while ($row = $res->fetch()) {
			$out[(string)$row['verdict']] = (int)$row['n'];
		}
		$res->closeCursor();
		return $out;
	}

	private function applyFilters(IQueryBuilder $qb, ?array $aliases, array $filters): void {
		if ($aliases !== null || !empty($filters['alias'])) {
			$sub = $this->db->getQueryBuilder();
			$sub->select('r.message_id')->from(self::RCPT_TABLE, 'r');
			$list = $aliases ?? [];
			if (!empty($filters['alias'])) {
				$list = $aliases === null ? [$filters['alias']] : array_values(array_intersect($aliases, [$filters['alias']]));
			}
			if ($list === []) {
				$qb->andWhere('1 = 0');
				return;
			}
			$sub->where($sub->expr()->in('r.alias', $qb->createNamedParameter($list, IQueryBuilder::PARAM_STR_ARRAY)));
			$qb->andWhere($qb->expr()->in('m.id', $qb->createFunction($sub->getSQL())));
		}
		if (!empty($filters['verdict'])) {
			$verdicts = is_array($filters['verdict']) ? $filters['verdict'] : explode(',', (string)$filters['verdict']);
			$qb->andWhere($qb->expr()->in('m.verdict', $qb->createNamedParameter($verdicts, IQueryBuilder::PARAM_STR_ARRAY)));
		}
		if (!empty($filters['since'])) {
			$qb->andWhere($qb->expr()->gte('m.processed_at', $qb->createNamedParameter((int)$filters['since'], IQueryBuilder::PARAM_INT)));
		}
		if (!empty($filters['newsletter'])) {
			$qb->andWhere($qb->expr()->eq('m.is_newsletter', $qb->createNamedParameter(1, IQueryBuilder::PARAM_INT)));
		}
		if (array_key_exists('dmarc', $filters)) {
			if ($filters['dmarc']) {
				$qb->andWhere($qb->expr()->isNotNull('m.dmarc_kind'));
			} else {
				$qb->andWhere($qb->expr()->isNull('m.dmarc_kind'));
			}
		}
		if (!empty($filters['search'])) {
			$like = '%' . $this->db->escapeLikeParameter(mb_strtolower((string)$filters['search'])) . '%';
			$p = $qb->createNamedParameter($like);
			$qb->andWhere($qb->expr()->orX(
				$qb->expr()->iLike('m.subject', $p),
				$qb->expr()->iLike('m.from_email', $p),
				$qb->expr()->iLike('m.from_name', $p),
			));
		}
	}

	/** @return list<Message> messages whose link scans are not finished */
	public function findPendingScans(int $limit, int $maxAgeSeconds): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('scan_pending', $qb->createNamedParameter(1, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->gte('processed_at', $qb->createNamedParameter(time() - $maxAgeSeconds, IQueryBuilder::PARAM_INT)))
			->orderBy('rescanned_at', 'ASC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}

	/**
	 * Newsletter senders grouped by list, for the "Newsletters" view.
	 *
	 * @param list<string>|null $aliases
	 * @return list<array{listKey: string, count: int, lastAt: int, lastId: int}>
	 */
	public function newsletterGroups(?array $aliases, int $limit = 200): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('m.list_key')
			->selectAlias($qb->func()->count('m.id'), 'n')
			->selectAlias($qb->func()->max('m.processed_at'), 'last_at')
			->selectAlias($qb->func()->max('m.id'), 'last_id')
			->from($this->getTableName(), 'm')
			->where($qb->expr()->eq('m.is_newsletter', $qb->createNamedParameter(1, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->isNotNull('m.list_key'))
			->groupBy('m.list_key')
			->orderBy('n', 'DESC')
			->setMaxResults($limit);
		$this->applyFilters($qb, $aliases, []);
		$res = $qb->executeQuery();
		$out = [];
		while ($row = $res->fetch()) {
			$out[] = ['listKey' => (string)$row['list_key'], 'count' => (int)$row['n'], 'lastAt' => (int)$row['last_at'], 'lastId' => (int)$row['last_id']];
		}
		$res->closeCursor();
		return $out;
	}

	/** @param list<string> $aliases */
	public function setRecipients(int $messageId, array $aliases): void {
		$del = $this->db->getQueryBuilder();
		$del->delete(self::RCPT_TABLE)->where($del->expr()->eq('message_id', $del->createNamedParameter($messageId, IQueryBuilder::PARAM_INT)));
		$del->executeStatement();
		foreach (array_unique($aliases) as $alias) {
			$ins = $this->db->getQueryBuilder();
			$ins->insert(self::RCPT_TABLE)->values([
				'message_id' => $ins->createNamedParameter($messageId, IQueryBuilder::PARAM_INT),
				'alias' => $ins->createNamedParameter($alias),
			]);
			$ins->executeStatement();
		}
	}

	/**
	 * Keep stored locations in sync after a folder move. When messages were moved one by one
	 * (merge) their UID changed: it is cleared so it is looked up again by Message-ID.
	 */
	public function renameFolder(string $from, string $to, bool $resetUid): void {
		$qb = $this->db->getQueryBuilder();
		$qb->select('id', 'folder')->from($this->getTableName())
			->where($qb->expr()->orX(
				$qb->expr()->eq('folder', $qb->createNamedParameter($from)),
				$qb->expr()->like('folder', $qb->createNamedParameter($this->db->escapeLikeParameter($from) . '/%')),
			));
		$res = $qb->executeQuery();
		$rows = $res->fetchAll();
		$res->closeCursor();
		foreach ($rows as $row) {
			$folder = (string)$row['folder'];
			$new = $to . substr($folder, strlen($from));
			$u = $this->db->getQueryBuilder();
			$u->update($this->getTableName())
				->set('folder', $u->createNamedParameter($new))
				->where($u->expr()->eq('id', $u->createNamedParameter((int)$row['id'], IQueryBuilder::PARAM_INT)));
			if ($resetUid && $folder === $from) {
				$u->set('uid', $u->createNamedParameter(null, IQueryBuilder::PARAM_NULL));
			}
			$u->executeStatement();
		}
	}

	/** A message was moved outside the normal flow (rules applied by hand…): update its stored location. */
	public function relocate(string $messageId, string $fromFolder, string $toFolder, ?int $newUid): void {
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('folder', $qb->createNamedParameter($toFolder))
			->set('uid', $qb->createNamedParameter($newUid, $newUid === null ? IQueryBuilder::PARAM_NULL : IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('message_id', $qb->createNamedParameter(mb_substr($messageId, 0, 250))))
			->andWhere($qb->expr()->eq('folder', $qb->createNamedParameter($fromFolder)));
		$qb->executeStatement();
	}

	/** Remove rows written in simulation mode (uid_validity = 0). */
	public function deleteSimulations(): void {
		$sel = $this->db->getQueryBuilder();
		$sel->select('id')->from($this->getTableName())
			->where($sel->expr()->eq('uid_validity', $sel->createNamedParameter(0, IQueryBuilder::PARAM_INT)));
		$res = $sel->executeQuery();
		$ids = [];
		while (($id = $res->fetchOne()) !== false) {
			$ids[] = (int)$id;
		}
		$res->closeCursor();
		foreach (array_chunk($ids, 500) as $chunk) {
			$d1 = $this->db->getQueryBuilder();
			$d1->delete(self::RCPT_TABLE)->where($d1->expr()->in('message_id', $d1->createNamedParameter($chunk, IQueryBuilder::PARAM_INT_ARRAY)));
			$d1->executeStatement();
			$d2 = $this->db->getQueryBuilder();
			$d2->delete($this->getTableName())->where($d2->expr()->in('id', $d2->createNamedParameter($chunk, IQueryBuilder::PARAM_INT_ARRAY)));
			$d2->executeStatement();
		}
	}

	public function deleteOlderThan(int $timestamp): int {
		$sel = $this->db->getQueryBuilder();
		$sel->select('id')->from($this->getTableName())
			->where($sel->expr()->lt('processed_at', $sel->createNamedParameter($timestamp, IQueryBuilder::PARAM_INT)))
			->setMaxResults(1000);
		$res = $sel->executeQuery();
		$ids = [];
		while (($id = $res->fetchOne()) !== false) {
			$ids[] = (int)$id;
		}
		$res->closeCursor();
		if ($ids === []) {
			return 0;
		}
		$d1 = $this->db->getQueryBuilder();
		$d1->delete(self::RCPT_TABLE)->where($d1->expr()->in('message_id', $d1->createNamedParameter($ids, IQueryBuilder::PARAM_INT_ARRAY)));
		$d1->executeStatement();
		$d2 = $this->db->getQueryBuilder();
		$d2->delete($this->getTableName())->where($d2->expr()->in('id', $d2->createNamedParameter($ids, IQueryBuilder::PARAM_INT_ARRAY)));
		return $d2->executeStatement();
	}
}
