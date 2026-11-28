<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Analysis\Analysis;
use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Analysis\MessageAnalyzer;
use OCA\ZerkMailShield\Analysis\RecipientResolver;
use OCA\ZerkMailShield\Analysis\ScoreResult;
use OCA\ZerkMailShield\Analysis\ScoringContext;
use OCA\ZerkMailShield\Analysis\SortRules;
use OCA\ZerkMailShield\Analysis\SpamScorer;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Db\Message;
use OCA\ZerkMailShield\Db\UnsubscriptionMapper;
use OCA\ZerkMailShield\Mail\MimeParser;
use OCA\ZerkMailShield\Mail\UrlTools;

/**
 * Turns a raw message into a verdict, tags and a destination folder.
 * Holds per-run caches; call reset() between runs.
 */
class MessageEvaluator {
	public const TAG_SUSPECT = '$suspect';
	public const TAG_SPAM = '$spam';
	public const TAG_DANGEROUS = '$dangereux';
	public const TAG_NEWSLETTER = '$newsletter';
	public const TAG_PENDING = '$analyse_en_cours';
	public const TAG_TRACKER = '$pixel_espion';
	public const ALL_TAGS = [self::TAG_SUSPECT, self::TAG_SPAM, self::TAG_DANGEROUS, self::TAG_NEWSLETTER, self::TAG_PENDING, self::TAG_TRACKER];

	/** A message is never shown as "being analysed" for longer than this. */
	private const MAX_PENDING_SECONDS = 6 * 3600;

	private ?ScoringContext $context = null;
	private ?SortRules $rules = null;

	public function __construct(
		private readonly Settings $settings,
		private readonly AliasDirectory $aliases,
		private readonly LinkScanService $linkScan,
		private readonly UnsubscriptionMapper $unsubs,
	) {
	}

	public function reset(): void {
		$this->context = null;
		$this->rules = null;
	}

	public function analyze(string $raw): Analysis {
		return (new MessageAnalyzer(
			$this->aliases->addresses(),
			$this->settings->string('imap_user'),
			$this->settings->list('internal_domains'),
			array_merge(MessageAnalyzer::DEFAULT_TRUSTED_LINK_DOMAINS, $this->settings->list('trusted_link_domains')),
			$this->settings->string('authserv_id'),
			max(1, $this->settings->int('max_urls_per_message')),
		))->analyze($raw);
	}

	/** True when every alias the message was sent to is in the "ignored addresses" list. */
	public function isIgnored(string $raw): bool {
		$ignored = $this->settings->list('ignored_recipients');
		if ($ignored === []) {
			return false;
		}
		$message = MimeParser::parse($raw);
		$matchedIgnored = (new RecipientResolver($ignored))->resolve($message);
		if ($matchedIgnored === []) {
			return false;
		}
		$all = (new RecipientResolver(array_merge($ignored, $this->aliases->addresses()), $this->settings->string('imap_user')))->resolve($message);
		return array_diff($all, $matchedIgnored) === [];
	}

	public function isDmarc(Analysis $a): bool {
		return $a->dmarc !== null && $this->settings->bool('dmarc_enabled');
	}

	public function dmarcFolder(): string {
		return $this->settings->string('dmarc_folder') ?: 'DMARC reports';
	}

	public function quarantineFolder(): string {
		return $this->settings->string('quarantine_folder') ?: 'Quarantine';
	}

	/** Score the message, querying the reputation services until $deadline. */
	public function evaluate(Message $entity, Analysis $a, int $deadline): void {
		$scorer = new SpamScorer();
		$ctx = $this->context();
		$first = $scorer->score($a->message, $a->links, $a->auth, $a->unsubscribe, $ctx);

		$files = array_column($a->files, 'sha256');
		$verdicts = ['urls' => [], 'domains' => [], 'files' => [], 'pending' => false];
		if ($a->scanUrls !== [] || $a->scanDomains !== [] || $files !== []) {
			if (time() < $deadline) {
				$verdicts = $this->linkScan->scanTargets($a->scanUrls, $a->scanDomains, $deadline, $first->score >= $ctx->suspectThreshold, $files);
			} else {
				$verdicts = $this->linkScan->cachedVerdicts($a->scanUrls, $a->scanDomains, $files);
				$verdicts['pending'] = $this->linkScan->scannersEnabled();
			}
		}
		$result = $scorer->score($a->message, $a->links, $a->auth, $a->unsubscribe, $ctx->withVerdicts($verdicts['urls'], $verdicts['domains'], $verdicts['files']));
		$this->applyResult($entity, $a, $result, $verdicts);
	}

	/** Fields that only depend on the message itself. */
	public function describe(Message $entity, Analysis $a): void {
		$m = $a->message;
		$from = $m->from();
		$entity->setMessageId(mb_substr($m->messageId(), 0, 250) ?: null);
		$entity->setSubject(mb_substr($m->subject(), 0, 990));
		$entity->setFromName($from !== null ? mb_substr($from->name, 0, 250) : null);
		$entity->setFromEmail($from !== null ? mb_substr($from->email, 0, 250) : null);
		$entity->setRecipients(implode(',', $a->recipients) ?: null);
		$entity->setSentAt($m->date()?->getTimestamp() ?? time());
		$entity->setAuth(json_encode($a->auth->toArray()) ?: null);
		$entity->setTrackers($a->trackers === [] ? null : json_encode($a->trackers, JSON_UNESCAPED_SLASHES));

		$attachments = [];
		foreach (array_slice($m->attachments(), 0, 30) as $att) {
			$attachments[] = ['name' => mb_substr($att->filename() ?? '', 0, 200), 'type' => $att->contentType, 'size' => strlen($att->rawBody)];
		}
		$entity->setAttachments($attachments === [] ? null : json_encode($attachments, JSON_UNESCAPED_UNICODE));

		$isNewsletter = $a->unsubscribe->isNewsletter();
		$entity->setIsNewsletter($isNewsletter ? 1 : 0);
		$entity->setUnsub($isNewsletter ? json_encode($a->unsubscribe->toArray()) : null);
		$listKey = $a->unsubscribe->listId !== '' ? strtolower($a->unsubscribe->listId) : ($from?->canonical() ?? '');
		$entity->setListKey($listKey !== '' ? mb_substr($listKey, 0, 250) : null);
	}

	/** @param array{urls: array, domains: array, files: array, pending: bool} $verdicts */
	private function applyResult(Message $entity, Analysis $a, ScoreResult $r, array $verdicts): void {
		$entity->setScore($r->score);
		$entity->setVerdict($r->verdict);
		$entity->setReasons(json_encode($r->reasons, JSON_UNESCAPED_UNICODE) ?: '[]');
		$pending = $verdicts['pending'];
		if ($pending && $entity->getProcessedAt() > 0 && time() - $entity->getProcessedAt() > self::MAX_PENDING_SECONDS) {
			$pending = false;
		}
		$entity->setScanPending($pending ? 1 : 0);
		$entity->setRescannedAt(time());

		$private = array_flip($a->privateUrls);
		$links = [];
		foreach (array_slice($a->links, 0, 60) as $link) {
			$host = $link->host();
			$urlVerdict = $verdicts['urls'][$link->url] ?? null;
			$domainVerdict = $verdicts['domains'][UrlTools::registrableDomain($host)] ?? null;
			$target = UrlTools::embeddedTarget($link->url);
			if ($target !== null) {
				$domainVerdict = $verdicts['domains'][UrlTools::registrableDomain(UrlTools::host($target))] ?? $domainVerdict;
			}
			$links[] = [
				'url' => mb_substr($link->url, 0, 600),
				'host' => $host,
				'text' => mb_substr($link->text, 0, 120),
				'verdict' => $urlVerdict !== null || $domainVerdict !== null ? LinkVerdict::worst((string)$urlVerdict, (string)$domainVerdict) : LinkVerdict::SKIPPED,
				'scanned' => $urlVerdict !== null,
				'unsubscribe' => isset($private[$link->url]) || $link->looksLikeUnsubscribe,
				'mismatch' => $link->displayMismatch(),
				'target' => $target !== null ? UrlTools::host($target) : null,
			];
		}
		$entity->setLinks(json_encode($links, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?: '[]');
		$entity->setLinksTotal(count($a->links));

		$filesByName = array_column($a->files, null, 'name');
		$attachments = Message::decode($entity->getAttachments());
		foreach ($attachments as &$att) {
			$file = $filesByName[$att['name'] ?? ''] ?? null;
			if ($file !== null) {
				$att['sha256'] = $file['sha256'];
				$att['verdict'] = $verdicts['files'][$file['sha256']] ?? LinkVerdict::SKIPPED;
			}
		}
		unset($att);
		$entity->setAttachments($attachments === [] ? null : json_encode($attachments, JSON_UNESCAPED_UNICODE));
	}

	/** @return list<string> IMAP keywords describing the message */
	public function tagsFor(Message $entity): array {
		$tags = match ($entity->getVerdict()) {
			Verdict::SUSPECT => [self::TAG_SUSPECT],
			Verdict::SPAM => [self::TAG_SPAM],
			Verdict::DANGEROUS => [self::TAG_DANGEROUS],
			default => [],
		};
		if ($entity->getIsNewsletter()) {
			$tags[] = self::TAG_NEWSLETTER;
		}
		if ($entity->getScanPending()) {
			$tags[] = self::TAG_PENDING;
		}
		if (Message::decode($entity->getTrackers()) !== []) {
			$tags[] = self::TAG_TRACKER;
		}
		return $tags;
	}

	/**
	 * Where the message goes: quarantine, then admin rules, then the folder of each alias.
	 *
	 * @return array{0: string, 1: list<string>} main folder, folders receiving a copy
	 */
	public function destination(Message $entity, string $inbox, ?Analysis $a = null): array {
		if ($this->settings->bool('quarantine_enabled') && Verdict::goesToQuarantine($entity->getVerdict())) {
			return [$this->quarantineFolder(), []];
		}
		if ($a !== null && ($ruleFolder = $this->rules()->match($a->message)) !== null) {
			return [$ruleFolder, []];
		}
		$recipients = $entity->recipientList();
		if ($this->settings->bool('sort_enabled') && $recipients !== []) {
			$folders = array_values(array_unique(array_map(fn ($alias) => $this->aliases->folderFor($alias), $recipients)));
			$main = array_shift($folders);
			return [$main, $this->settings->bool('copy_to_all_recipients') ? $folders : []];
		}
		$unmatched = trim($this->settings->string('unmatched_folder'), '/ ');
		return [$unmatched !== '' && $this->settings->bool('sort_enabled') ? $unmatched : $inbox, []];
	}

	public function rules(): SortRules {
		return $this->rules ??= SortRules::fromJson($this->settings->string('sort_rules') ?: '[]');
	}

	private function context(): ScoringContext {
		return $this->context ??= new ScoringContext(
			$this->settings->list('internal_domains'),
			$this->aliases->internalNames(),
			$this->settings->list('allow_list'),
			$this->settings->list('block_list'),
			$this->unsubs->successfulMap(),
			[],
			[],
			max(1, $this->settings->int('suspect_threshold')),
			max(2, $this->settings->int('spam_threshold')),
			time(),
		);
	}
}
