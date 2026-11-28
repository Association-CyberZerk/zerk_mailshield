<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Db\Message;
use OCA\ZerkMailShield\Db\MessageMapper;
use OCA\ZerkMailShield\Imap\ImapException;

/**
 * Human decisions on a message: release from quarantine, send to quarantine, re-analyse.
 * A human decision is final: later rescans never change the verdict again.
 */
class MessageActionService {
	public function __construct(
		private readonly Settings $settings,
		private readonly MessageMapper $messages,
		private readonly MessageEvaluator $evaluator,
		private readonly MailboxProcessor $processor,
		private readonly ClientFactory $clients,
	) {
	}

	public function release(Message $m, string $userId, bool $trustSender): Message {
		$released = clone $m;
		$released->setVerdict(Verdict::CLEAN);
		[$target] = $this->evaluator->destination($released, $this->settings->string('imap_inbox') ?: 'INBOX');
		$this->moveAndTag($m, $target, [], MessageEvaluator::ALL_TAGS);
		$m->setVerdict(Verdict::CLEAN);
		$this->markOverridden($m, 'manual_release', $userId);
		if ($trustSender && $m->getFromEmail()) {
			$this->addToList('allow_list', (string)$m->getFromEmail());
		}
		return $this->messages->update($m);
	}

	public function quarantine(Message $m, string $userId, bool $blockSender): Message {
		$this->moveAndTag($m, $this->evaluator->quarantineFolder(), [MessageEvaluator::TAG_SPAM], [MessageEvaluator::TAG_SUSPECT, MessageEvaluator::TAG_PENDING]);
		$m->setVerdict(Verdict::SPAM);
		$this->markOverridden($m, 'manual_quarantine', $userId);
		if ($blockSender && $m->getFromEmail()) {
			$this->addToList('block_list', (string)$m->getFromEmail());
		}
		return $this->messages->update($m);
	}

	public function rescan(Message $m): Message {
		return $this->processor->rescan($m);
	}

	/**
	 * @param list<string> $add
	 * @param list<string> $remove
	 */
	private function moveAndTag(Message $m, string $target, array $add, array $remove): void {
		if ($m->getUidValidity() === 0) {
			return; // simulation row: nothing was done on the server
		}
		$this->clients->withSession(function (MailboxSession $session) use ($m, $target, $add, $remove): void {
			$imap = $session->imap;
			$current = (string)$m->getFolder();
			$imap->select($session->folder($current));
			$uid = $m->getUid();
			if ($uid === null || $imap->fetchMeta([$uid]) === []) {
				$uid = $imap->findByMessageId((string)$m->getMessageId());
			}
			if ($uid === null) {
				throw new ImapException(sprintf('Message not found in "%s" (moved or deleted?)', $current));
			}
			if ($this->settings->bool('tags_enabled')) {
				$imap->removeFlags($uid, $remove);
				$imap->addFlags($uid, $add);
			}
			if (mb_strtolower($current) !== mb_strtolower($target)) {
				$m->setUid($imap->move($uid, $session->folder($target)));
				$m->setFolder($target);
			}
		});
	}

	private function markOverridden(Message $m, string $code, string $userId): void {
		$m->setOverridden(1);
		$m->setScanPending(0);
		$reasons = Message::decode($m->getReasons());
		array_unshift($reasons, ['code' => $code, 'points' => 0, 'params' => [$userId]]);
		$m->setReasons(json_encode($reasons, JSON_UNESCAPED_UNICODE) ?: '[]');
	}

	private function addToList(string $key, string $value): void {
		$list = $this->settings->list($key);
		if (!in_array(strtolower($value), $list, true)) {
			$list[] = strtolower($value);
			$this->settings->save([$key => $list]);
		}
	}
}
