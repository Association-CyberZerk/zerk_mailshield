<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use JsonSerializable;
use OCP\AppFramework\Db\Entity;

/**
 * Cached reputation of a URL or a domain.
 *
 * @method string getKind()
 * @method void setKind(string $v)
 * @method string getValue()
 * @method void setValue(string $v)
 * @method string getValueHash()
 * @method void setValueHash(string $v)
 * @method string|null getDomain()
 * @method void setDomain(?string $v)
 * @method string getVerdict()
 * @method void setVerdict(string $v)
 * @method string|null getVtVerdict()
 * @method void setVtVerdict(?string $v)
 * @method int getVtMalicious()
 * @method void setVtMalicious(int $v)
 * @method int getVtEngines()
 * @method void setVtEngines(int $v)
 * @method string|null getVtPending()
 * @method void setVtPending(?string $v)
 * @method int getVtCheckedAt()
 * @method void setVtCheckedAt(int $v)
 * @method string|null getArVerdict()
 * @method void setArVerdict(?string $v)
 * @method string|null getArPending()
 * @method void setArPending(?string $v)
 * @method string|null getArPermalink()
 * @method void setArPermalink(?string $v)
 * @method int getArCheckedAt()
 * @method void setArCheckedAt(int $v)
 * @method int getIsPrivate()
 * @method void setIsPrivate(int $v)
 * @method string|null getDetail()
 * @method void setDetail(?string $v)
 * @method string|null getUhVerdict()
 * @method void setUhVerdict(?string $v)
 * @method int getUhCheckedAt()
 * @method void setUhCheckedAt(int $v)
 * @method int getLastSeenAt()
 * @method void setLastSeenAt(int $v)
 * @method int getCreatedAt()
 * @method void setCreatedAt(int $v)
 */
class Scan extends Entity implements JsonSerializable {
	public const KIND_URL = 'url';
	public const KIND_DOMAIN = 'domain';
	public const KIND_FILE = 'file';

	protected $kind;
	protected $value;
	protected $valueHash;
	protected $domain;
	protected $verdict = 'pending';
	protected $vtVerdict;
	protected $vtMalicious = 0;
	protected $vtEngines = 0;
	protected $vtPending;
	protected $vtCheckedAt = 0;
	protected $arVerdict;
	protected $arPending;
	protected $arPermalink;
	protected $arCheckedAt = 0;
	protected $isPrivate = 0;
	protected $detail;
	protected $uhVerdict;
	protected $uhCheckedAt = 0;
	protected $lastSeenAt = 0;
	protected $createdAt = 0;

	public function __construct() {
		foreach (['vtMalicious', 'vtEngines', 'vtCheckedAt', 'arCheckedAt', 'uhCheckedAt', 'isPrivate', 'lastSeenAt', 'createdAt'] as $p) {
			$this->addType($p, 'integer');
		}
	}

	public static function hashOf(string $value): string {
		return hash('sha256', $value);
	}

	public function jsonSerialize(): array {
		$vtLink = match ($this->kind) {
			self::KIND_DOMAIN => 'https://www.virustotal.com/gui/domain/' . rawurlencode((string)$this->value),
			self::KIND_FILE => 'https://www.virustotal.com/gui/file/' . rawurlencode((string)$this->value),
			default => 'https://www.virustotal.com/gui/url/' . hash('sha256', (string)$this->value),
		};
		return [
			'id' => $this->id,
			'kind' => $this->kind,
			'value' => $this->value,
			'domain' => $this->domain,
			'verdict' => $this->verdict,
			'vt' => [
				'verdict' => $this->vtVerdict,
				'malicious' => $this->vtMalicious,
				'engines' => $this->vtEngines,
				'pending' => $this->vtPending !== null,
				'checkedAt' => $this->vtCheckedAt,
				'link' => $this->vtCheckedAt > 0 ? $vtLink : null,
			],
			'anyrun' => [
				'verdict' => $this->arVerdict,
				'pending' => $this->arPending !== null,
				'link' => $this->arPermalink,
				'checkedAt' => $this->arCheckedAt,
			],
			'urlhaus' => [
				'verdict' => $this->uhVerdict,
				'checkedAt' => $this->uhCheckedAt,
			],
			'private' => (bool)$this->isPrivate,
			'detail' => $this->detail,
			'lastSeenAt' => $this->lastSeenAt,
		];
	}
}
