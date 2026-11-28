<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use OCA\ZerkMailShield\Analysis\DmarcReport;
use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<DmarcEntry>
 */
class DmarcMapper extends QBMapper {
	public function __construct(IDBConnection $db) {
		parent::__construct($db, 'zms_dmarc', DmarcEntry::class);
	}

	public function exists(string $org, string $reportId): bool {
		if ($reportId === '') {
			return false;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('id')->from($this->getTableName())
			->where($qb->expr()->eq('org', $qb->createNamedParameter($org)))
			->andWhere($qb->expr()->eq('report_id', $qb->createNamedParameter($reportId)))
			->setMaxResults(1);
		$res = $qb->executeQuery();
		$found = $res->fetchOne() !== false;
		$res->closeCursor();
		return $found;
	}

	/** Store the summary of an aggregate report, once per (organisation, report id). */
	public function store(int $messageId, DmarcReport $report): void {
		if ($this->exists($report->orgName, $report->reportId)) {
			return;
		}
		$entry = new DmarcEntry();
		$entry->setMessageDbId($messageId);
		$entry->setKind($report->kind);
		$entry->setOrg(mb_substr($report->orgName, 0, 250) ?: null);
		$entry->setReportId(mb_substr($report->reportId, 0, 250) ?: null);
		$entry->setDomain($report->domain ?: null);
		$entry->setPolicy($report->policy ?: null);
		$entry->setDateBegin($report->dateBegin);
		$entry->setDateEnd($report->dateEnd ?: time());
		$entry->setTotal($report->totalMessages());
		$entry->setPassed($report->passingMessages());
		$entry->setFailing(json_encode($report->failingSources()) ?: '[]');
		$entry->setCreatedAt(time());
		$this->insert($entry);
	}

	/** @return list<DmarcEntry> */
	public function recent(int $since, int $limit = 200): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->gte('date_end', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->orderBy('date_end', 'DESC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}
}
