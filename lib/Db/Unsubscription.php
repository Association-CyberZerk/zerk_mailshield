<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use JsonSerializable;
use OCP\AppFramework\Db\Entity;

/**
 * @method string getListKey()
 * @method void setListKey(string $v)
 * @method string getAlias()
 * @method void setAlias(string $v)
 * @method string|null getMethod()
 * @method void setMethod(?string $v)
 * @method string getStatus()
 * @method void setStatus(string $v)
 * @method string|null getDetail()
 * @method void setDetail(?string $v)
 * @method string|null getUserId()
 * @method void setUserId(?string $v)
 * @method int getCreatedAt()
 * @method void setCreatedAt(int $v)
 */
class Unsubscription extends Entity implements JsonSerializable {
	public const STATUS_DONE = 'done';
	public const STATUS_SENT = 'sent';
	public const STATUS_MANUAL = 'manual';
	public const STATUS_FAILED = 'failed';

	protected $listKey;
	protected $alias = '';
	protected $method;
	protected $status;
	protected $detail;
	protected $userId;
	protected $createdAt = 0;

	public function __construct() {
		$this->addType('createdAt', 'integer');
	}

	public function jsonSerialize(): array {
		return [
			'listKey' => $this->listKey,
			'alias' => $this->alias,
			'method' => $this->method,
			'status' => $this->status,
			'detail' => $this->detail,
			'userId' => $this->userId,
			'createdAt' => $this->createdAt,
		];
	}
}
