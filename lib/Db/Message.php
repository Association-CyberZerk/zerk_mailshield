<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Db;

use JsonSerializable;
use OCP\AppFramework\Db\Entity;

/**
 * @method string|null getMessageId()
 * @method void setMessageId(?string $v)
 * @method int getUidValidity()
 * @method void setUidValidity(int $v)
 * @method int getSrcUid()
 * @method void setSrcUid(int $v)
 * @method string|null getFolder()
 * @method void setFolder(?string $v)
 * @method int|null getUid()
 * @method void setUid(?int $v)
 * @method string|null getSubject()
 * @method void setSubject(?string $v)
 * @method string|null getFromName()
 * @method void setFromName(?string $v)
 * @method string|null getFromEmail()
 * @method void setFromEmail(?string $v)
 * @method string|null getRecipients()
 * @method void setRecipients(?string $v)
 * @method int getSentAt()
 * @method void setSentAt(int $v)
 * @method int getProcessedAt()
 * @method void setProcessedAt(int $v)
 * @method int getRescannedAt()
 * @method void setRescannedAt(int $v)
 * @method int getSize()
 * @method void setSize(int $v)
 * @method int getScore()
 * @method void setScore(int $v)
 * @method string getVerdict()
 * @method void setVerdict(string $v)
 * @method string|null getReasons()
 * @method void setReasons(?string $v)
 * @method string|null getAuth()
 * @method void setAuth(?string $v)
 * @method string|null getLinks()
 * @method void setLinks(?string $v)
 * @method int getLinksTotal()
 * @method void setLinksTotal(int $v)
 * @method string|null getAttachments()
 * @method void setAttachments(?string $v)
 * @method int getScanPending()
 * @method void setScanPending(int $v)
 * @method int getIsNewsletter()
 * @method void setIsNewsletter(int $v)
 * @method string|null getListKey()
 * @method void setListKey(?string $v)
 * @method string|null getUnsub()
 * @method void setUnsub(?string $v)
 * @method string|null getDmarcKind()
 * @method void setDmarcKind(?string $v)
 * @method string|null getTrackers()
 * @method void setTrackers(?string $v)
 * @method int getOverridden()
 * @method void setOverridden(int $v)
 */
class Message extends Entity implements JsonSerializable {
	protected $messageId;
	protected $uidValidity = 0;
	protected $srcUid = 0;
	protected $folder;
	protected $uid;
	protected $subject;
	protected $fromName;
	protected $fromEmail;
	protected $recipients;
	protected $sentAt = 0;
	protected $processedAt = 0;
	protected $rescannedAt = 0;
	protected $size = 0;
	protected $score = 0;
	protected $verdict = 'clean';
	protected $reasons;
	protected $auth;
	protected $links;
	protected $linksTotal = 0;
	protected $attachments;
	protected $scanPending = 0;
	protected $isNewsletter = 0;
	protected $listKey;
	protected $unsub;
	protected $dmarcKind;
	protected $overridden = 0;
	protected $trackers;

	public function __construct() {
		foreach (['uidValidity', 'srcUid', 'uid', 'sentAt', 'processedAt', 'rescannedAt', 'size', 'score', 'linksTotal', 'scanPending', 'isNewsletter', 'overridden'] as $p) {
			$this->addType($p, 'integer');
		}
	}

	/** @return list<string> */
	public function recipientList(): array {
		return array_values(array_filter(explode(',', (string)$this->recipients)));
	}

	public static function decode(?string $json): array {
		if ($json === null || $json === '') {
			return [];
		}
		$data = json_decode($json, true);
		return is_array($data) ? $data : [];
	}

	public function jsonSerialize(): array {
		return [
			'id' => $this->id,
			'messageId' => $this->messageId,
			'folder' => $this->folder,
			'subject' => $this->subject,
			'fromName' => $this->fromName,
			'fromEmail' => $this->fromEmail,
			'recipients' => $this->recipientList(),
			'sentAt' => $this->sentAt,
			'processedAt' => $this->processedAt,
			'size' => $this->size,
			'score' => $this->score,
			'verdict' => $this->verdict,
			'reasons' => self::decode($this->reasons),
			'auth' => self::decode($this->auth),
			'links' => self::decode($this->links),
			'linksTotal' => $this->linksTotal,
			'attachments' => self::decode($this->attachments),
			'scanPending' => (bool)$this->scanPending,
			'isNewsletter' => (bool)$this->isNewsletter,
			'listKey' => $this->listKey,
			'unsub' => self::decode($this->unsub),
			'dmarcKind' => $this->dmarcKind,
			'overridden' => (bool)$this->overridden,
			'trackers' => self::decode($this->trackers),
		];
	}
}
