<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\AppInfo\Application;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Db\Message;
use OCA\ZerkMailShield\Db\MessageMapper;
use OCP\IGroupManager;
use OCP\IURLGenerator;
use OCP\IUserManager;
use OCP\Mail\IMailer;
use OCP\L10N\IFactory;
use OCP\IL10N;
use OCP\Notification\IManager;
use Psr\Log\LoggerInterface;

/**
 * Nextcloud notifications when a mail is quarantined, and the weekly quarantine digest.
 */
class NotificationService {
	public function __construct(
		private readonly Settings $settings,
		private readonly AliasDirectory $aliases,
		private readonly IManager $manager,
		private readonly IGroupManager $groupManager,
		private readonly IUserManager $userManager,
		private readonly IMailer $mailer,
		private readonly IURLGenerator $urlGenerator,
		private readonly MessageMapper $messages,
		private readonly IFactory $l10nFactory,
		private readonly LoggerInterface $logger,
	) {
	}

	/** People concerned by a message: users of its aliases, or the admins when no alias matched. */
	public function recipientsOf(Message $m): array {
		$users = [];
		foreach ($m->recipientList() as $alias) {
			foreach ($this->aliases->get($alias)?->userIdList() ?? [] as $uid) {
				$users[$uid] = true;
			}
		}
		if ($users === []) {
			foreach ($this->groupManager->get('admin')?->getUsers() ?? [] as $user) {
				$users[$user->getUID()] = true;
			}
		}
		return array_keys($users);
	}

	public function quarantined(Message $m): void {
		$mode = $this->settings->string('notify_quarantine');
		if ($mode === 'off' || ($mode === 'dangerous' && $m->getVerdict() !== Verdict::DANGEROUS)) {
			return;
		}
		$reason = null;
		foreach (Message::decode($m->getReasons()) as $r) {
			if (($r['points'] ?? 0) > 0) {
				$reason = ['code' => (string)($r['code'] ?? ''), 'params' => $r['params'] ?? []];
				break;
			}
		}
		foreach ($this->recipientsOf($m) as $uid) {
			try {
				$notification = $this->manager->createNotification();
				$notification->setApp(Application::APP_ID)
					->setUser($uid)
					->setDateTime(new \DateTime())
					->setObject('message', (string)$m->getId())
					->setSubject('quarantined', [
						'subject' => mb_substr((string)$m->getSubject(), 0, 120),
						'from' => (string)($m->getFromName() ?: $m->getFromEmail()),
						'verdict' => $m->getVerdict(),
						'reason' => $reason,
					]);
				$this->manager->notify($notification);
			} catch (\Throwable $e) {
				$this->logger->warning('Notification failed: ' . $e->getMessage());
			}
		}
	}

	/**
	 * Weekly summary of each person's quarantine, by e-mail (or as a notification when the
	 * user has no e-mail address). @return int number of digests sent
	 */
	public function sendDigests(): int {
		if (!$this->settings->bool('weekly_digest') || !$this->settings->bool('quarantine_enabled')) {
			return 0;
		}
		$users = [];
		foreach ($this->aliases->all() as $alias) {
			foreach ($alias->userIdList() as $uid) {
				$users[$uid] = true;
			}
		}
		foreach ($this->groupManager->get('admin')?->getUsers() ?? [] as $user) {
			$users[$user->getUID()] = true;
		}
		$since = time() - 7 * 86400;
		$sent = 0;
		$link = $this->urlGenerator->linkToRouteAbsolute('zerk_mailshield.page.index') . '#quarantine';
		foreach (array_keys($users) as $uid) {
			$user = $this->userManager->get($uid);
			if ($user === null || !$user->isEnabled()) {
				continue;
			}
			$visible = $this->aliases->visibleAliasesFor($uid);
			$items = $this->messages->search($visible, ['verdict' => 'spam,dangerous', 'since' => $since, 'dmarc' => false], 50);
			if ($items === []) {
				continue;
			}
			$dangerous = count(array_filter($items, static fn (Message $m) => $m->getVerdict() === Verdict::DANGEROUS));
			try {
				$email = $user->getEMailAddress();
				if ($email !== null && $email !== '') {
					$l = $this->l10nFactory->get(Application::APP_ID, $this->l10nFactory->getUserLanguage($user));
					$this->mailDigest($l, $email, $user->getDisplayName(), $items, $dangerous, $link);
				} else {
					$n = $this->manager->createNotification();
					$n->setApp(Application::APP_ID)->setUser($uid)->setDateTime(new \DateTime())
						->setObject('digest', gmdate('o-\WW'))
						->setSubject('digest', ['count' => count($items), 'dangerous' => $dangerous]);
					$this->manager->notify($n);
				}
				$sent++;
			} catch (\Throwable $e) {
				$this->logger->warning('Digest for ' . $uid . ' failed: ' . $e->getMessage());
			}
		}
		return $sent;
	}

	/** @param list<Message> $items */
	private function mailDigest(IL10N $l, string $email, string $name, array $items, int $dangerous, string $link): void {
		$count = count($items);
		$template = $this->mailer->createEMailTemplate(Application::APP_ID . '.digest', ['count' => $count]);
		$template->setSubject($l->n('Mail Shield: %n message quarantined this week', 'Mail Shield: %n messages quarantined this week', $count));
		$template->addHeader();
		$template->addHeading($l->t('Hello %s,', [$name]));
		$template->addBodyText($l->n(
			'%n message sent to you was quarantined during the last 7 days.',
			'%n messages sent to you were quarantined during the last 7 days.',
			$count,
		) . ($dangerous > 0 ? ' ' . $l->n('%n of them is dangerous.', '%n of them are dangerous.', $dangerous) : '')
			. ' ' . $l->t('Check that no legitimate message is in there: you can release it in one click from Mail Shield.'));
		foreach (array_slice($items, 0, 20) as $m) {
			$template->addBodyListItem(
				sprintf('%s — %s', (string)($m->getSubject() ?: $l->t('(no subject)')), (string)($m->getFromName() ?: $m->getFromEmail())),
				$m->getVerdict() === Verdict::DANGEROUS ? $l->t('Dangerous') : $l->t('Spam'),
			);
		}
		if ($count > 20) {
			$template->addBodyText($l->n('… and %n more.', '… and %n more.', $count - 20));
		}
		$template->addBodyButton($l->t('Open the quarantine'), $link);
		$template->addFooter();
		$message = $this->mailer->createMessage();
		$message->setTo([$email => $name]);
		$message->useTemplate($template);
		$this->mailer->send($message);
	}
}
