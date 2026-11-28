<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\BackgroundJob;

use OCA\ZerkMailShield\Service\NotificationService;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\IJob;
use OCP\BackgroundJob\TimedJob;

/** Weekly quarantine summary for every person who has an alias. */
class WeeklyDigestJob extends TimedJob {
	public function __construct(
		ITimeFactory $time,
		private readonly NotificationService $notifications,
	) {
		parent::__construct($time);
		$this->setInterval(7 * 86400);
		$this->setTimeSensitivity(IJob::TIME_INSENSITIVE);
	}

	protected function run($argument): void {
		$this->notifications->sendDigests();
	}
}
