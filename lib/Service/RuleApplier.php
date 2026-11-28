<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Analysis\DmarcReport;
use OCA\ZerkMailShield\Db\MessageMapper;
use OCA\ZerkMailShield\Mail\MimeParser;

/**
 * Applies the sorting rules (and DMARC filing) to messages already sitting in a folder.
 * Spam scoring is not redone, and messages sent to ignored addresses are left alone.
 */
class RuleApplier {
	private const MAX_FETCH_BYTES = 2 * 1024 * 1024;

	public function __construct(
		private readonly Settings $settings,
		private readonly ClientFactory $clients,
		private readonly MessageEvaluator $evaluator,
		private readonly MessageMapper $messages,
	) {
	}

	/**
	 * @param callable(string): void $log
	 * @return array{checked: int, moved: int}
	 */
	public function apply(string $path, bool $dryRun, callable $log): array {
		try {
			return $this->clients->withSession(fn (MailboxSession $s) => $this->applyWith($s, $path, $dryRun, $log));
		} finally {
			$this->evaluator->reset();
		}
	}

	private function applyWith(MailboxSession $session, string $path, bool $dryRun, callable $log): array {
		$imap = $session->imap;
		$source = $session->find($path) ?? throw new \InvalidArgumentException('Folder not found: ' . $path);
		$imap->select($source);
		$uids = $imap->searchUids('ALL');
		$rules = $this->evaluator->rules();
		$dmarcFolder = $this->settings->bool('dmarc_enabled') ? $this->evaluator->dmarcFolder() : null;

		$plan = [];
		foreach ($uids as $uid) {
			$raw = $imap->fetchRaw($uid, self::MAX_FETCH_BYTES);
			if ($raw === null || $this->evaluator->isIgnored($raw)) {
				continue;
			}
			$message = MimeParser::parse($raw);
			$target = $dmarcFolder !== null && DmarcReport::detectKind($message) !== null ? $dmarcFolder : $rules->match($message);
			if ($target !== null && mb_strtolower($target) !== mb_strtolower($path)) {
				$plan[] = [$uid, $target, $message->subject(), $message->messageId()];
			}
		}

		foreach ($plan as [$uid, $target, $subject, $messageId]) {
			$log(sprintf('%s"%s" → %s', $dryRun ? '[dry-run] ' : '', mb_substr($subject, 0, 70), $target));
			if ($dryRun) {
				continue;
			}
			$newUid = $imap->move($uid, $session->folder($target));
			$imap->select($source);
			if ($messageId !== '') {
				$this->messages->relocate($messageId, $path, $target, $newUid);
			}
		}
		return ['checked' => count($uids), 'moved' => count($plan)];
	}
}
