<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Service\NotificationService;
use OCA\ZerkMailShield\Service\QuarantineCleaner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class Quarantine extends Command {
	public function __construct(
		private readonly NotificationService $notifications,
		private readonly QuarantineCleaner $cleaner,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:quarantine')
			->setDescription('Send the quarantine digest now, or move old quarantined messages to the trash')
			->addArgument('action', InputArgument::REQUIRED, 'digest | purge')
			->addOption('days', null, InputOption::VALUE_REQUIRED, 'purge: minimum age in days (default: the configured value)');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		try {
			if ($input->getArgument('action') === 'purge') {
				$days = $input->getOption('days');
				$moved = $this->cleaner->purge(null, $days !== null ? (int)$days : null);
				$output->writeln(sprintf('%d quarantined message(s) moved to the trash', $moved));
				return self::SUCCESS;
			}
			$output->writeln(sprintf('%d digest(s) sent', $this->notifications->sendDigests()));
			return self::SUCCESS;
		} catch (\Throwable $e) {
			$output->writeln('<error>' . $e->getMessage() . '</error>');
			return self::FAILURE;
		}
	}
}
