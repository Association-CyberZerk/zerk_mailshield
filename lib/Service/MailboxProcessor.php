<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Analysis\DmarcReport;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Db\DmarcMapper;
use OCA\ZerkMailShield\Db\Message;
use OCA\ZerkMailShield\Db\MessageMapper;
use OCA\ZerkMailShield\Db\ScanMapper;
use OCA\ZerkMailShield\Imap\ImapException;
use Psr\Log\LoggerInterface;

/**
 * Reads new mail of the shared mailbox, has it evaluated and files it.
 */
class MailboxProcessor {
	private const LOCK_TTL = 900;
	private const RESCAN_BATCH = 15;
	private const RESCAN_MIN_INTERVAL = 120;
	private const RESCAN_MAX_AGE = 3 * 86400;

	private ?MailboxSession $session = null;
	private bool $canTag = true;

	public function __construct(
		private readonly Settings $settings,
		private readonly ClientFactory $clients,
		private readonly AliasDirectory $aliases,
		private readonly MessageEvaluator $evaluator,
		private readonly MessageMapper $messages,
		private readonly DmarcMapper $dmarc,
		private readonly ScanMapper $scans,
		private readonly LinkScanService $linkScan,
		private readonly NotificationService $notifications,
		private readonly QuarantineCleaner $quarantine,
		private readonly LoggerInterface $logger,
	) {
	}

	/**
	 * @param callable(string): void|null $log progress output for occ
	 */
	public function run(?int $limit = null, bool $force = false, ?bool $dryRun = null, ?callable $log = null): RunSummary {
		$summary = new RunSummary();
		$log ??= static function (string $line): void {
		};
		if (!$force && !$this->settings->bool('processing_enabled')) {
			$summary->skipped = 'Processing is disabled';
			return $summary;
		}
		$dryRun ??= $this->settings->bool('dry_run');
		$summary->dryRun = $dryRun;
		if (!$this->lock()) {
			$summary->skipped = 'Another run is in progress';
			return $summary;
		}
		$deadline = time() + max(10, $this->settings->int('max_run_seconds'));
		try {
			$imap = $this->clients->imap();
			$imap->connect();
			$this->session = new MailboxSession($imap);
			$this->processNew($summary, $limit ?? $this->settings->int('batch_size'), $deadline, $dryRun, $log);
			if (time() < $deadline) {
				$this->rescanPending($summary, $deadline, $dryRun, $log);
			}
			if (time() < $deadline) {
				$summary->sandboxDone = $this->linkScan->pollSandbox(20, $deadline);
			}
			$this->dailyHousekeeping();
			$this->settings->setState('last_error', '');
		} catch (\Throwable $e) {
			$summary->error = $e->getMessage();
			$this->settings->setState('last_error', mb_substr($e->getMessage(), 0, 1000));
			$this->logger->error('Mail Shield run failed: ' . $e->getMessage(), ['exception' => $e]);
		} finally {
			$this->session?->close();
			$this->session = null;
			$this->evaluator->reset();
			$this->unlock();
			$this->settings->setState('last_run_at', (string)time());
			$this->settings->setState('last_run', json_encode($summary->toArray()) ?: '{}');
		}
		return $summary;
	}

	private function processNew(RunSummary $summary, int $limit, int $deadline, bool $dryRun, callable $log): void {
		$imap = $this->session->imap;
		$inbox = $this->inbox();
		$info = $imap->select($inbox);
		$this->canTag = $this->settings->bool('tags_enabled')
			&& (in_array('\\*', $info['permanentflags'], true) || $info['permanentflags'] === []);

		// Simulation rows use uid_validity 0 and their own cursor, so that switching to real
		// mode later still files every message.
		$cursorKey = $dryRun ? 'dry_last_uid' : 'last_uid';
		$storedValidity = $dryRun ? 0 : $info['uidvalidity'];
		if (!$dryRun) {
			$this->messages->deleteSimulations();
		}
		if ((int)$this->settings->state('uidvalidity', '0') !== $info['uidvalidity']) {
			// First run, or mailbox recreated: by default only mail arriving from now on
			$start = $this->settings->bool('process_existing') ? 0 : max(0, $info['uidnext'] - 1);
			$this->settings->setState('uidvalidity', (string)$info['uidvalidity']);
			$this->settings->setState('last_uid', (string)$start);
			$this->settings->setState('dry_last_uid', (string)$start);
			$log(sprintf('New cursor for %s: UID > %d', $inbox, $start));
		}
		if (!$dryRun && $this->settings->bool('sort_enabled')) {
			// Create everyone's folder up front so it shows in Mail before their first message
			foreach ($this->aliases->addresses() as $alias) {
				$this->session->folder($this->aliases->folderFor($alias));
			}
		}

		$lastUid = (int)$this->settings->state($cursorKey, $this->settings->state('last_uid', '0'));
		$uids = array_slice($imap->uidsAfter($lastUid), 0, max(1, $limit));
		$meta = $imap->fetchMeta($uids);
		$maxBytes = $this->settings->int('max_message_bytes');
		foreach ($uids as $uid) {
			if (time() >= $deadline) {
				$summary->truncated = true;
				break;
			}
			if ($this->messages->findBySource($storedValidity, $uid) === null) {
				$size = $meta[$uid]['size'] ?? 0;
				$raw = $imap->fetchRaw($uid, $size > $maxBytes ? $maxBytes : 0);
				if ($raw !== null && $this->evaluator->isIgnored($raw)) {
					$summary->ignored++;
					$log(sprintf('UID %d skipped (ignored address)', $uid));
				} elseif ($raw !== null) {
					try {
						$entity = $this->handle($inbox, $storedValidity, $uid, $raw, $size, $deadline, $dryRun);
						$summary->count($entity);
						$log(sprintf('UID %d "%s" → %s (%s, score %d)', $uid, mb_substr((string)$entity->getSubject(), 0, 60), $entity->getFolder(), $entity->getVerdict(), $entity->getScore()));
					} catch (ImapException $e) {
						throw $e; // connection problem: retry the same message next time
					} catch (\Throwable $e) {
						// A message we cannot analyse must not block the queue; it stays in the inbox
						$summary->failed++;
						$this->logger->error(sprintf('Cannot process UID %d: %s', $uid, $e->getMessage()), ['exception' => $e]);
						$log(sprintf('UID %d failed: %s', $uid, $e->getMessage()));
					}
				}
			}
			$this->settings->setState($cursorKey, (string)$uid);
		}
	}

	private function handle(string $inbox, int $uidValidity, int $uid, string $raw, int $size, int $deadline, bool $dryRun): Message {
		$analysis = $this->evaluator->analyze($raw);
		$entity = new Message();
		$entity->setUidValidity($uidValidity);
		$entity->setSrcUid($uid);
		$entity->setSize($size ?: strlen($raw));
		$entity->setProcessedAt(time());
		$this->evaluator->describe($entity, $analysis);

		$tags = [];
		$copies = [];
		$markSeen = false;
		if ($this->evaluator->isDmarc($analysis)) {
			$entity->setDmarcKind($analysis->dmarc->kind);
			$entity->setVerdict(Verdict::CLEAN);
			$destination = $this->evaluator->dmarcFolder();
			$markSeen = $this->settings->bool('dmarc_mark_seen');
		} else {
			$this->evaluator->evaluate($entity, $analysis, $deadline);
			$tags = $this->evaluator->tagsFor($entity);
			[$destination, $copies] = $this->evaluator->destination($entity, $inbox, $analysis);
		}

		$entity->setFolder($destination);
		$entity->setUid($dryRun ? $uid : $this->file($uid, $inbox, $destination, $copies, $tags, $markSeen));
		$entity = $this->messages->insert($entity);
		$this->messages->setRecipients($entity->getId(), $entity->recipientList());
		if ($analysis->dmarc !== null && $analysis->dmarc->kind === DmarcReport::KIND_AGGREGATE) {
			$this->dmarc->store($entity->getId(), $analysis->dmarc);
		}
		if (!$dryRun && Verdict::goesToQuarantine($entity->getVerdict())) {
			$this->notifications->quarantined($entity);
		}
		return $entity;
	}

	/**
	 * Tag, copy and move one message of the inbox.
	 *
	 * @param list<string> $copies
	 * @param list<string> $tags
	 * @return int|null its UID in the destination folder
	 */
	private function file(int $uid, string $inbox, string $destination, array $copies, array $tags, bool $markSeen): ?int {
		$imap = $this->session->imap;
		if ($this->canTag && $tags !== []) {
			$imap->addFlags($uid, $tags);
		}
		if ($markSeen) {
			$imap->addFlags($uid, ['\\Seen']);
		}
		foreach ($copies as $copy) {
			$imap->copy($uid, $this->session->folder($copy));
		}
		if (mb_strtolower($destination) === mb_strtolower($inbox)) {
			return $uid;
		}
		return $imap->move($uid, $this->session->folder($destination));
	}

	/**
	 * Messages whose links were still being checked: score them again and, if the verdict got
	 * worse (a link turned out to be malicious), move them to quarantine.
	 */
	private function rescanPending(RunSummary $summary, int $deadline, bool $dryRun, callable $log): void {
		foreach ($this->messages->findPendingScans(self::RESCAN_BATCH, self::RESCAN_MAX_AGE) as $entity) {
			if (time() >= $deadline) {
				return;
			}
			if (time() - $entity->getRescannedAt() < self::RESCAN_MIN_INTERVAL) {
				continue;
			}
			try {
				if ($this->rescanWith($this->session, $entity, $deadline, $dryRun)) {
					$summary->escalated++;
					$log(sprintf('"%s" escalated to %s and moved to quarantine', mb_substr((string)$entity->getSubject(), 0, 60), $entity->getVerdict()));
				}
			} catch (ImapException $e) {
				throw $e;
			} catch (\Throwable $e) {
				$this->logger->warning('Rescan failed: ' . $e->getMessage(), ['exception' => $e]);
				$entity->setScanPending(0);
				$this->messages->update($entity);
			}
		}
	}

	/** Re-evaluate one message now (user action). */
	public function rescan(Message $entity): Message {
		$this->clients->withSession(fn (MailboxSession $s) => $this->rescanWith($s, $entity, time() + 25, false));
		$this->evaluator->reset();
		return $entity;
	}

	/** @return bool true when the message was escalated to quarantine */
	private function rescanWith(MailboxSession $session, Message $entity, int $deadline, bool $dryRun): bool {
		$imap = $session->imap;
		$isSimulation = $entity->getUidValidity() === 0; // simulated messages never left the inbox
		$dryRun = $dryRun || $isSimulation;
		$folder = $isSimulation ? $this->inbox() : (string)$entity->getFolder();
		$imap->select($session->folder($folder));
		$uid = $isSimulation ? $entity->getSrcUid() : $entity->getUid();
		$maxBytes = $this->settings->int('max_message_bytes');
		$raw = $uid !== null ? $imap->fetchRaw($uid, $maxBytes) : null;
		if ($raw === null) {
			$uid = $imap->findByMessageId((string)$entity->getMessageId());
			$raw = $uid !== null ? $imap->fetchRaw($uid, $maxBytes) : null;
		}
		if ($raw === null) {
			// Moved or deleted by someone: stop tracking it
			$entity->setScanPending(0);
			$this->messages->update($entity);
			return false;
		}

		$analysis = $this->evaluator->analyze($raw);
		$before = $entity->getVerdict();
		$entity->setTrackers($analysis->trackers === [] ? null : json_encode($analysis->trackers, JSON_UNESCAPED_SLASHES));
		$this->evaluator->evaluate($entity, $analysis, $deadline);
		if ($entity->getOverridden()) {
			$entity->setVerdict($before); // a human decision always wins
		}
		$tags = $this->evaluator->tagsFor($entity);
		if (!$dryRun && $this->settings->bool('tags_enabled')) {
			$imap->removeFlags($uid, array_values(array_diff(MessageEvaluator::ALL_TAGS, $tags)));
			$imap->addFlags($uid, $tags);
		}

		$escalated = !$dryRun && !$entity->getOverridden()
			&& Verdict::rank($entity->getVerdict()) > Verdict::rank($before)
			&& $this->settings->bool('quarantine_enabled') && Verdict::goesToQuarantine($entity->getVerdict())
			&& mb_strtolower($folder) !== mb_strtolower($this->evaluator->quarantineFolder());
		if ($escalated) {
			$quarantine = $this->evaluator->quarantineFolder();
			$entity->setUid($imap->move($uid, $session->folder($quarantine)));
			$entity->setFolder($quarantine);
			$this->notifications->quarantined($entity);
		} else {
			$entity->setUid($uid);
		}
		$this->messages->update($entity);
		return $escalated;
	}

	private function dailyHousekeeping(): void {
		if (time() - (int)$this->settings->state('housekeeping_at', '0') < 86400) {
			return;
		}
		$this->settings->setState('housekeeping_at', (string)time());
		$days = $this->settings->int('retention_days');
		if ($days > 0) {
			$this->messages->deleteOlderThan(time() - $days * 86400);
			$this->scans->deleteUnusedSince(time() - max($days, 30) * 86400);
		}
		try {
			$this->quarantine->purge($this->session);
		} catch (ImapException $e) {
			$this->logger->warning('Quarantine clean-up failed: ' . $e->getMessage());
		}
	}

	private function inbox(): string {
		return $this->settings->string('imap_inbox') ?: 'INBOX';
	}

	private function lock(): bool {
		$since = (int)$this->settings->state('lock', '0');
		if ($since > 0 && time() - $since < self::LOCK_TTL) {
			return false;
		}
		$this->settings->setState('lock', (string)time());
		return true;
	}

	private function unlock(): void {
		$this->settings->setState('lock', '0');
	}
}
