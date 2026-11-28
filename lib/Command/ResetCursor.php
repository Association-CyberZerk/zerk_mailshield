<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Service\Settings;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class ResetCursor extends Command {
	public function __construct(
		private readonly Settings $settings,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:reset-cursor')
			->setDescription('Move the inbox reading position, or release a stale lock')
			->addOption('from-uid', null, InputOption::VALUE_REQUIRED, 'process again the messages with a UID above this value (0 = whole inbox)')
			->addOption('unlock', null, InputOption::VALUE_NONE, 'release the lock left by a crashed run');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		if ($input->getOption('unlock')) {
			$this->settings->setState('lock', '0');
			$output->writeln('Lock released');
		}
		$from = $input->getOption('from-uid');
		if ($from !== null) {
			$uid = (string)max(0, (int)$from);
			$this->settings->setState('last_uid', $uid);
			$this->settings->setState('dry_last_uid', $uid);
			$output->writeln(sprintf('Inbox messages with a UID above %s will be processed on the next run.', $uid));
		}
		$output->writeln(sprintf('Current cursor: UIDVALIDITY %s, last UID %s', $this->settings->state('uidvalidity', '?'), $this->settings->state('last_uid', '?')));
		return self::SUCCESS;
	}
}
