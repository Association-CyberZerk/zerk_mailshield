<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use JsonSerializable;
use OCP\AppFramework\Db\Entity;

/**
 * Mapping alias address -> people (Nextcloud users) and IMAP folder.
 *
 * @method string getAlias()
 * @method void setAlias(string $v)
 * @method string|null getLabel()
 * @method void setLabel(?string $v)
 * @method string|null getFolder()
 * @method void setFolder(?string $v)
 * @method string|null getUserIds()
 * @method void setUserIds(?string $v)
 */
class Alias extends Entity implements JsonSerializable {
	protected $alias;
	protected $label;
	protected $folder;
	protected $userIds;

	/** @return list<string> */
	public function userIdList(): array {
		return array_values(array_filter(array_map('trim', explode(',', (string)$this->userIds))));
	}

	public function jsonSerialize(): array {
		return [
			'id' => $this->id,
			'alias' => $this->alias,
			'label' => $this->label,
			'folder' => $this->folder,
			'userIds' => $this->userIdList(),
		];
	}
}
