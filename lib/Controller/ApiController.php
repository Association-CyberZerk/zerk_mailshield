<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Controller;

use OCA\ZerkMailShield\AppInfo\Application;
use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Analysis\ReasonCatalog;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Db\DmarcMapper;
use OCA\ZerkMailShield\Db\Message;
use OCA\ZerkMailShield\Db\MessageMapper;
use OCA\ZerkMailShield\Db\ScanMapper;
use OCA\ZerkMailShield\Db\UnsubscriptionMapper;
use OCA\ZerkMailShield\Scan\ScannerException;
use OCA\ZerkMailShield\Service\AliasDirectory;
use OCA\ZerkMailShield\Service\LinkScanService;
use OCA\ZerkMailShield\Service\MessageActionService;
use OCA\ZerkMailShield\Service\QuotaService;
use OCA\ZerkMailShield\Service\Settings;
use OCA\ZerkMailShield\Service\UnsubscribeService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\UserRateLimit;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IUserSession;
use Psr\Log\LoggerInterface;

/**
 * JSON API of the user page. Every message is checked against the aliases the user may see.
 */
class ApiController extends Controller {
	public function __construct(
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly IL10N $l,
		private readonly AliasDirectory $aliases,
		private readonly MessageMapper $messages,
		private readonly ScanMapper $scans,
		private readonly DmarcMapper $dmarc,
		private readonly UnsubscriptionMapper $unsubs,
		private readonly UnsubscribeService $unsubscribe,
		private readonly MessageActionService $actions,
		private readonly LinkScanService $linkScan,
		private readonly QuotaService $quota,
		private readonly Settings $settings,
		private readonly LoggerInterface $logger,
	) {
		parent::__construct(Application::APP_ID, $request);
	}

	#[NoAdminRequired]
	public function overview(): JSONResponse {
		return $this->guard(function () {
			$visible = $this->aliases->visibleAliasesFor($this->uid());
			$lastRun = json_decode($this->settings->state('last_run', '{}'), true) ?: [];
			return [
				'week' => $this->messages->countByVerdict($visible, time() - 7 * 86400),
				'lastRunAt' => (int)$this->settings->state('last_run_at', '0'),
				'lastRun' => $this->isAdmin() ? $lastRun : ['processed' => $lastRun['processed'] ?? 0],
				'lastError' => $this->isAdmin() ? $this->settings->state('last_error') : '',
				'enabled' => $this->settings->bool('processing_enabled'),
				'dryRun' => $this->settings->bool('dry_run'),
				'virustotal' => [
					'enabled' => $this->linkScan->vtEnabled(),
					'remaining' => $this->quota->remainingToday('virustotal', $this->settings->int('vt_daily_quota')),
				],
				'urlhaus' => ['enabled' => $this->linkScan->urlhausEnabled()],
				'anyrun' => [
					'mode' => $this->linkScan->anyRunMode(),
					'remaining' => $this->quota->remainingToday('anyrun_sandbox', $this->settings->int('anyrun_daily_quota')),
				],
			];
		});
	}

	#[NoAdminRequired]
	public function messages(string $verdict = '', string $search = '', string $alias = '', bool $newsletter = false, string $kind = 'mail', int $limit = 50, int $offset = 0): JSONResponse {
		return $this->guard(function () use ($verdict, $search, $alias, $newsletter, $kind, $limit, $offset) {
			$visible = $this->aliases->visibleAliasesFor($this->uid());
			$filters = ['verdict' => $verdict, 'search' => trim($search), 'alias' => strtolower(trim($alias)), 'newsletter' => $newsletter];
			if ($kind === 'dmarc' || $kind === 'mail') {
				$filters['dmarc'] = $kind === 'dmarc';
			}
			return [
				'total' => $this->messages->count($visible, $filters),
				'items' => array_map(fn (Message $m) => $this->summary($m), $this->messages->search($visible, $filters, $limit, $offset)),
			];
		});
	}

	#[NoAdminRequired]
	public function message(int $id): JSONResponse {
		return $this->guard(function () use ($id) {
			$m = $this->loadMessage($id);
			$data = $this->present($m);
			$recipient = $m->recipientList()[0] ?? '';
			$data['unsubscription'] = $m->getListKey() ? $this->unsubs->findOne((string)$m->getListKey(), $recipient)?->jsonSerialize() : null;
			return $data;
		});
	}

	#[NoAdminRequired]
	#[UserRateLimit(limit: 30, period: 600)]
	public function unsubscribe(int $id): JSONResponse {
		return $this->guard(fn () => $this->unsubscribe->unsubscribe($this->loadMessage($id), $this->uid()));
	}

	#[NoAdminRequired]
	public function confirmUnsubscribe(int $id): JSONResponse {
		return $this->guard(function () use ($id) {
			$this->unsubscribe->confirmManual($this->loadMessage($id), $this->uid());
			return ['status' => 'done'];
		});
	}

	#[NoAdminRequired]
	public function release(int $id, bool $trust = false): JSONResponse {
		return $this->guard(function () use ($id, $trust) {
			$m = $this->loadMessage($id);
			if ($m->getVerdict() === Verdict::DANGEROUS && !$this->isAdmin()) {
				throw new \InvalidArgumentException($this->l->t('This message contains a dangerous item: only an administrator can release it'));
			}
			return $this->present($this->actions->release($m, $this->uid(), $trust && $this->isAdmin()));
		});
	}

	#[NoAdminRequired]
	public function quarantine(int $id, bool $block = false): JSONResponse {
		return $this->guard(fn () => $this->present($this->actions->quarantine($this->loadMessage($id), $this->uid(), $block && $this->isAdmin())));
	}

	#[NoAdminRequired]
	#[UserRateLimit(limit: 20, period: 600)]
	public function rescan(int $id): JSONResponse {
		return $this->guard(fn () => $this->present($this->actions->rescan($this->loadMessage($id))));
	}

	#[NoAdminRequired]
	public function newsletters(): JSONResponse {
		return $this->guard(function () {
			$visible = $this->aliases->visibleAliasesFor($this->uid());
			$unsubscriptions = [];
			foreach ($this->unsubs->findAll() as $u) {
				// Unsubscriptions done for a colleague's alias stay private to them
				if ($visible !== null && !in_array(strtolower((string)$u->getAlias()), $visible, true)) {
					continue;
				}
				$unsubscriptions[strtolower($u->getListKey())][] = $u->jsonSerialize();
			}
			$out = [];
			foreach ($this->messages->newsletterGroups($visible) as $group) {
				try {
					$last = $this->messages->find($group['lastId']);
				} catch (DoesNotExistException) {
					continue;
				}
				$out[] = [
					'listKey' => $group['listKey'],
					'count' => $group['count'],
					'lastAt' => $group['lastAt'],
					'lastId' => $group['lastId'],
					'fromName' => $last->getFromName(),
					'fromEmail' => $last->getFromEmail(),
					'subject' => $last->getSubject(),
					'verdict' => $last->getVerdict(),
					'recipients' => $last->recipientList(),
					'method' => Message::decode($last->getUnsub())['method'] ?? null,
					'unsubscriptions' => $unsubscriptions[strtolower($group['listKey'])] ?? [],
				];
			}
			return $out;
		});
	}

	#[NoAdminRequired]
	public function links(string $verdict = '', string $search = '', int $limit = 200): JSONResponse {
		// Full URLs can contain colleagues' personal tokens
		if (!$this->isAdmin()) {
			return $this->forbidden();
		}
		return $this->guard(fn () => array_map(static fn ($s) => $s->jsonSerialize(), $this->scans->recent($limit, $verdict ?: null, $search ?: null)));
	}

	#[NoAdminRequired]
	#[UserRateLimit(limit: 20, period: 3600)]
	public function checkLink(string $url, bool $sandbox = false): JSONResponse {
		return $this->guard(fn () => $this->linkScan->checkNow($url, $sandbox)->jsonSerialize());
	}

	#[NoAdminRequired]
	#[UserRateLimit(limit: 10, period: 3600)]
	public function sandboxLink(int $id): JSONResponse {
		if (!$this->isAdmin()) {
			return $this->forbidden();
		}
		return $this->guard(function () use ($id) {
			$scan = $this->scans->find($id);
			$this->linkScan->submitSandbox($scan);
			return $scan->jsonSerialize();
		});
	}

	#[NoAdminRequired]
	public function dmarcReports(int $days = 30): JSONResponse {
		if (!$this->isAdmin()) {
			return $this->forbidden();
		}
		return $this->guard(fn () => array_map(static fn ($d) => $d->jsonSerialize(), $this->dmarc->recent(time() - max(1, $days) * 86400)));
	}

	private function present(Message $m): array {
		$data = $m->jsonSerialize();
		$data['reasons'] = ReasonCatalog::renderAll($data['reasons'], $this->l);
		return $data;
	}

	/** Lighter version for lists. */
	private function summary(Message $m): array {
		$data = $this->present($m);
		$bad = 0;
		$worst = LinkVerdict::SKIPPED;
		foreach ($data['links'] as $link) {
			if (in_array($link['verdict'], [LinkVerdict::MALICIOUS, LinkVerdict::SUSPICIOUS], true)) {
				$bad++;
			}
			if ($worst === LinkVerdict::SKIPPED || LinkVerdict::rank($link['verdict']) > LinkVerdict::rank($worst)) {
				$worst = $link['verdict'] === LinkVerdict::SKIPPED ? $worst : $link['verdict'];
			}
		}
		$data['linksWorst'] = $worst;
		$data['linksBad'] = $bad;
		$data['reasons'] = array_slice($data['reasons'], 0, 3);
		unset($data['links'], $data['auth']);
		return $data;
	}

	private function loadMessage(int $id): Message {
		$m = $this->messages->find($id);
		$recipients = $m->recipientList();
		if (!$this->isAdmin() && ($recipients === [] || !$this->aliases->canSee($this->uid(), $recipients))) {
			throw new DoesNotExistException('Not visible to this user');
		}
		return $m;
	}

	private function guard(callable $fn): JSONResponse {
		try {
			return new JSONResponse($fn());
		} catch (DoesNotExistException) {
			return new JSONResponse(['message' => $this->l->t('Message not found')], Http::STATUS_NOT_FOUND);
		} catch (ScannerException|\InvalidArgumentException $e) {
			return new JSONResponse(['message' => $e->getMessage()], Http::STATUS_BAD_REQUEST);
		} catch (\Throwable $e) {
			$this->logger->error('API error: ' . $e->getMessage(), ['exception' => $e]);
			// Server details (mailbox, paths, SQL) are for administrators and the log only
			$message = $this->isAdmin() ? $e->getMessage() : $this->l->t('Something went wrong. An administrator can find the details in the Nextcloud log.');
			return new JSONResponse(['message' => $message], Http::STATUS_INTERNAL_SERVER_ERROR);
		}
	}

	private function forbidden(): JSONResponse {
		return new JSONResponse(['message' => $this->l->t('Administrators only')], Http::STATUS_FORBIDDEN);
	}

	private function uid(): string {
		return (string)$this->userSession->getUser()?->getUID();
	}

	private function isAdmin(): bool {
		return $this->aliases->isAdmin($this->uid());
	}
}
