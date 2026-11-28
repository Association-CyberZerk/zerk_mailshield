<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use JsonSerializable;
use OCP\AppFramework\Db\Entity;

/**
 * @method int|null getMessageDbId()
 * @method void setMessageDbId(?int $v)
 * @method string getKind()
 * @method void setKind(string $v)
 * @method string|null getOrg()
 * @method void setOrg(?string $v)
 * @method string|null getReportId()
 * @method void setReportId(?string $v)
 * @method string|null getDomain()
 * @method void setDomain(?string $v)
 * @method string|null getPolicy()
 * @method void setPolicy(?string $v)
 * @method int getDateBegin()
 * @method void setDateBegin(int $v)
 * @method int getDateEnd()
 * @method void setDateEnd(int $v)
 * @method int getTotal()
 * @method void setTotal(int $v)
 * @method int getPassed()
 * @method void setPassed(int $v)
 * @method string|null getFailing()
 * @method void setFailing(?string $v)
 * @method int getCreatedAt()
 * @method void setCreatedAt(int $v)
 */
class DmarcEntry extends Entity implements JsonSerializable {
	protected $messageDbId;
	protected $kind;
	protected $org;
	protected $reportId;
	protected $domain;
	protected $policy;
	protected $dateBegin = 0;
	protected $dateEnd = 0;
	protected $total = 0;
	protected $passed = 0;
	protected $failing;
	protected $createdAt = 0;

	public function __construct() {
		foreach (['messageDbId', 'dateBegin', 'dateEnd', 'total', 'passed', 'createdAt'] as $p) {
			$this->addType($p, 'integer');
		}
	}

	public function jsonSerialize(): array {
		return [
			'id' => $this->id,
			'kind' => $this->kind,
			'org' => $this->org,
			'reportId' => $this->reportId,
			'domain' => $this->domain,
			'policy' => $this->policy,
			'dateBegin' => $this->dateBegin,
			'dateEnd' => $this->dateEnd,
			'total' => $this->total,
			'passed' => $this->passed,
			'failed' => max(0, $this->total - $this->passed),
			'failing' => Message::decode($this->failing),
		];
	}
}
