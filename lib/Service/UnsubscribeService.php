<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Analysis\MailtoRequest;
use OCA\ZerkMailShield\Analysis\UnsubscribeInfo;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Db\Message;
use OCA\ZerkMailShield\Db\Unsubscription;
use OCA\ZerkMailShield\Db\UnsubscriptionMapper;
use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\HttpException;
use OCA\ZerkMailShield\Smtp\SmtpClient;
use OCA\ZerkMailShield\Smtp\SmtpException;
use OCP\IL10N;
use Psr\Log\LoggerInterface;

class UnsubscribeService {
	public function __construct(
		private readonly Settings $settings,
		private readonly UnsubscriptionMapper $mapper,
		private readonly AliasDirectory $aliases,
		private readonly ClientFactory $clients,
		private readonly HttpClient $http,
		private readonly LoggerInterface $logger,
		private readonly IL10N $l,
	) {
	}

	/**
	 * @return array{status: string, method: ?string, detail: string, url?: string}
	 */
	public function unsubscribe(Message $message, string $userId): array {
		if (in_array($message->getVerdict(), [Verdict::SPAM, Verdict::DANGEROUS], true)) {
			return $this->record($message, $userId, null, Unsubscription::STATUS_FAILED,
				$this->l->t('Refused: "unsubscribing" from spam confirms that the address is active. Block the sender instead.'));
		}
		$data = Message::decode($message->getUnsub());
		if ($data === []) {
			return $this->record($message, $userId, null, Unsubscription::STATUS_FAILED, $this->l->t('No unsubscribe link found in this message'));
		}
		$info = UnsubscribeInfo::fromArray($data);
		$alias = $this->aliasFor($message, $userId);

		$errors = [];
		// 1. RFC 8058 one-click: a POST, no browser, no confirmation page
		if ($info->bestMethod() === UnsubscribeInfo::METHOD_ONE_CLICK && ($url = $info->oneClickUrl()) !== null) {
			try {
				$res = $this->http->request('POST', $url, ['Content-Type' => 'application/x-www-form-urlencoded'], 'List-Unsubscribe=One-Click', false, 20);
				if ($res->ok()) {
					return $this->record($message, $userId, UnsubscribeInfo::METHOD_ONE_CLICK, Unsubscription::STATUS_DONE, $this->l->t('One-click unsubscription accepted (HTTP %s)', [$res->status]), $alias);
				}
				$errors[] = 'one-click: HTTP ' . $res->status;
			} catch (HttpException $e) {
				$errors[] = 'one-click: ' . $e->getMessage();
			}
		}
		// 2. mailto: send the request from the shared mailbox
		foreach ($info->mailtos as $mailto) {
			try {
				$detail = $this->sendMailto($mailto, $message, $alias);
				return $this->record($message, $userId, UnsubscribeInfo::METHOD_MAILTO, Unsubscription::STATUS_SENT, $detail, $alias);
			} catch (SmtpException|\InvalidArgumentException $e) {
				$errors[] = 'e-mail: ' . $e->getMessage();
				$this->logger->warning('Unsubscribe by e-mail failed: ' . $e->getMessage());
			}
		}
		// 3. Web page the user has to open (may need a confirmation click)
		$manual = $info->manualUrl();
		if ($manual !== null) {
			$res = $this->record($message, $userId, UnsubscribeInfo::METHOD_LINK, Unsubscription::STATUS_MANUAL,
				$this->l->t('Open the unsubscribe page to finish') . ($errors !== [] ? ' (' . implode('; ', $errors) . ')' : ''), $alias);
			$res['url'] = $manual;
			return $res;
		}
		return $this->record($message, $userId, null, Unsubscription::STATUS_FAILED, $this->l->t('Failed: %s', [implode('; ', $errors)]), $alias);
	}

	private function sendMailto(string $mailto, Message $message, string $alias): string {
		$request = MailtoRequest::fromUri($mailto, (string)$message->getFromEmail(), Message::decode($message->getAuth()));
		$mailbox = $this->settings->string('imap_user');
		$from = $this->settings->bool('smtp_from_alias') && $alias !== '' ? $alias : $mailbox;
		$domain = substr(strrchr($mailbox, '@') ?: '@localhost', 1);
		$raw = SmtpClient::buildMessage($from, $request->to, $request->subject, MailtoRequest::BODY, $domain);
		$this->clients->smtp()->send($from, [$request->to], $raw);
		return $this->l->t('Request sent by e-mail to %1$s from %2$s', [$request->to, $from]);
	}

	private function aliasFor(Message $message, string $userId): string {
		$recipients = $message->recipientList();
		$visible = $this->aliases->visibleAliasesFor($userId);
		if ($visible !== null) {
			$recipients = array_values(array_intersect($recipients, $visible)) ?: $recipients;
		}
		return $recipients[0] ?? '';
	}

	/** @return array{status: string, method: ?string, detail: string} */
	private function record(Message $message, string $userId, ?string $method, string $status, string $detail, string $alias = ''): array {
		$listKey = (string)$message->getListKey();
		if ($listKey !== '' && $status !== Unsubscription::STATUS_FAILED) {
			$u = new Unsubscription();
			$u->setListKey($listKey);
			$u->setAlias($alias);
			$u->setMethod($method);
			$u->setStatus($status);
			$u->setDetail(mb_substr($detail, 0, 500));
			$u->setUserId($userId);
			$u->setCreatedAt(time());
			$this->mapper->upsert($u);
		}
		return ['status' => $status, 'method' => $method, 'detail' => $detail];
	}

	/** Mark a manual unsubscription as finished (user confirmed on the web page). */
	public function confirmManual(Message $message, string $userId): void {
		$alias = $this->aliasFor($message, $userId);
		$u = new Unsubscription();
		$u->setListKey((string)$message->getListKey());
		$u->setAlias($alias);
		$u->setMethod(UnsubscribeInfo::METHOD_LINK);
		$u->setStatus(Unsubscription::STATUS_DONE);
		$u->setDetail($this->l->t('Confirmed manually'));
		$u->setUserId($userId);
		$u->setCreatedAt(time());
		$this->mapper->upsert($u);
	}
}
