<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use Psr\Log\LoggerInterface;

/**
 * Moves old quarantined messages to the Trash. Nothing is deleted outright: the Trash keeps
 * a last chance to recover a false positive.
 */
class QuarantineCleaner {
	private const TRASH_NAMES = ['trash', 'corbeille', 'deleted items', 'deleted messages'];

	public function __construct(
		private readonly Settings $settings,
		private readonly ClientFactory $clients,
		private readonly LoggerInterface $logger,
	) {
	}

	/** @return int number of messages moved */
	public function purge(?MailboxSession $session = null, ?int $days = null): int {
		$days ??= $this->settings->int('quarantine_retention_days');
		if ($days <= 0 || !$this->settings->bool('quarantine_enabled')) {
			return 0;
		}
		if ($session === null) {
			return $this->clients->withSession(fn (MailboxSession $s) => $this->purge($s, $days));
		}

		$quarantine = $session->find($this->settings->string('quarantine_folder') ?: 'Quarantine');
		if ($quarantine === null) {
			return 0;
		}
		$trash = $this->trashFolder($session);
		$imap = $session->imap;
		$imap->select($quarantine);
		$uids = $imap->searchUids('BEFORE ' . gmdate('j-M-Y', time() - $days * 86400));
		foreach ($uids as $uid) {
			if ($trash !== null) {
				$imap->move($uid, $trash);
			} else {
				$imap->addFlags($uid, ['\\Deleted']);
			}
		}
		if ($trash === null && $uids !== []) {
			$imap->command('EXPUNGE');
		}
		if ($uids !== []) {
			$this->logger->info(sprintf('%d quarantined message(s) older than %d days moved to %s', count($uids), $days, $trash ?? 'deletion'));
		}
		return count($uids);
	}

	private function trashFolder(MailboxSession $session): ?string {
		$boxes = $session->mailboxes();
		foreach ($boxes as $box) {
			if (in_array('\\Trash', $box['flags'], true)) {
				return $box['name'];
			}
		}
		foreach ($boxes as $box) {
			$leaf = mb_strtolower(preg_replace('/^.*[.\/]/', '', $box['name']) ?? '');
			if (in_array($leaf, self::TRASH_NAMES, true)) {
				return $box['name'];
			}
		}
		return null;
	}
}
