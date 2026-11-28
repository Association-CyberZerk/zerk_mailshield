<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use OCP\AppFramework\Db\QBMapper;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<Alias>
 */
class AliasMapper extends QBMapper {
	public function __construct(IDBConnection $db) {
		parent::__construct($db, 'zms_aliases', Alias::class);
	}

	/** @return list<Alias> */
	public function findAll(): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())->orderBy('alias', 'ASC');
		return $this->findEntities($qb);
	}

	/**
	 * Replace the whole mapping.
	 *
	 * @param list<array{alias: string, label?: string, folder?: string, userIds?: list<string>}> $rows
	 */
	public function replaceAll(array $rows): void {
		$this->db->beginTransaction();
		try {
			$qb = $this->db->getQueryBuilder();
			$qb->delete($this->getTableName())->executeStatement();
			$seen = [];
			foreach ($rows as $row) {
				$alias = strtolower(trim((string)$row['alias']));
				if ($alias === '' || isset($seen[$alias])) {
					continue;
				}
				$seen[$alias] = true;
				$e = new Alias();
				$e->setAlias($alias);
				$e->setLabel(trim((string)($row['label'] ?? '')) ?: null);
				$e->setFolder(trim((string)($row['folder'] ?? '')) ?: null);
				$e->setUserIds(implode(',', array_map('trim', $row['userIds'] ?? [])) ?: null);
				$this->insert($e);
			}
			$this->db->commit();
		} catch (\Throwable $e) {
			$this->db->rollBack();
			throw $e;
		}
	}
}
