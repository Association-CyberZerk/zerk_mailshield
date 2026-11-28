<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\BackgroundJob;

use OCA\ZerkMailShield\Service\MailboxProcessor;
use OCA\ZerkMailShield\Service\Settings;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\IJob;
use OCP\BackgroundJob\TimedJob;

/**
 * Polls the shared mailbox. Requires Nextcloud's system cron (recommended every 5 minutes).
 */
class ProcessMailboxJob extends TimedJob {
	public function __construct(
		ITimeFactory $time,
		private readonly MailboxProcessor $processor,
		Settings $settings,
	) {
		parent::__construct($time);
		$this->setInterval(max(60, $settings->int('poll_interval')));
		$this->setTimeSensitivity(IJob::TIME_SENSITIVE);
		$this->setAllowParallelRuns(false);
	}

	protected function run($argument): void {
		$this->processor->run();
	}
}
