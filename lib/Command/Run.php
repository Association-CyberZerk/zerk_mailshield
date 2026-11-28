<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Service\MailboxProcessor;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class Run extends Command {
	public function __construct(
		private readonly MailboxProcessor $processor,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:run')
			->setDescription('Analyse and file the new messages of the shared mailbox')
			->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'maximum number of messages')
			->addOption('dry-run', null, InputOption::VALUE_NONE, 'analyse without moving or tagging anything')
			->addOption('force', 'f', InputOption::VALUE_NONE, 'run even when automatic processing is disabled');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$limit = $input->getOption('limit');
		$summary = $this->processor->run(
			$limit !== null ? (int)$limit : null,
			(bool)$input->getOption('force'),
			$input->getOption('dry-run') ? true : null,
			static fn (string $line) => $output->writeln($line),
		);
		if ($summary->skipped !== null) {
			$output->writeln('<comment>' . $summary->skipped . '</comment>');
			return self::SUCCESS;
		}
		$output->writeln(json_encode($summary->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
		if ($summary->error !== null) {
			$output->writeln('<error>' . $summary->error . '</error>');
			return self::FAILURE;
		}
		return self::SUCCESS;
	}
}
