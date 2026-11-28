<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Notification;

use OCA\ZerkMailShield\AppInfo\Application;
use OCA\ZerkMailShield\Analysis\ReasonCatalog;
use OCP\IURLGenerator;
use OCP\L10N\IFactory;
use OCP\Notification\INotification;
use OCP\Notification\INotifier;
use OCP\Notification\UnknownNotificationException;

class Notifier implements INotifier {
	public function __construct(
		private readonly IURLGenerator $urlGenerator,
		private readonly IFactory $l10nFactory,
	) {
	}

	public function getID(): string {
		return Application::APP_ID;
	}

	public function getName(): string {
		return $this->l10nFactory->get(Application::APP_ID)->t('Mail Shield');
	}

	public function prepare(INotification $notification, string $languageCode): INotification {
		if ($notification->getApp() !== Application::APP_ID) {
			throw new UnknownNotificationException();
		}
		$l = $this->l10nFactory->get(Application::APP_ID, $languageCode);
		$p = $notification->getSubjectParameters();
		$notification->setIcon($this->urlGenerator->getAbsoluteURL($this->urlGenerator->imagePath(Application::APP_ID, 'app-dark.svg')));
		$notification->setLink($this->urlGenerator->linkToRouteAbsolute(Application::APP_ID . '.page.index') . '#quarantine');

		switch ($notification->getSubject()) {
			case 'quarantined':
				$dangerous = ($p['verdict'] ?? '') === 'dangerous';
				$subject = (string)($p['subject'] ?? '');
				$notification->setParsedSubject($dangerous
					? $l->t('Dangerous message quarantined: "%s"', [$subject])
					: $l->t('Spam quarantined: "%s"', [$subject]));
				$reason = isset($p['reason']) && is_array($p['reason']) ? ReasonCatalog::render($p['reason'], $l) : '';
				$advice = $dangerous
					? $l->t('Do not open its links or attachments.')
					: $l->t('If this is a mistake, release it from Mail Shield.');
				$notification->setParsedMessage(trim($l->t('From %s.', [(string)($p['from'] ?? '?')]) . ' ' . $reason . ' — ' . $advice));
				return $notification;
			case 'digest':
				$count = (int)($p['count'] ?? 0);
				$notification->setParsedSubject($l->n('Quarantine: %n message this week', 'Quarantine: %n messages this week', $count));
				$notification->setParsedMessage($l->n('Including %n dangerous one. Check that no legitimate message is in there.', 'Including %n dangerous ones. Check that no legitimate message is in there.', (int)($p['dangerous'] ?? 0)));
				return $notification;
		}
		throw new UnknownNotificationException();
	}
}
