<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Service\LinkScanService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class ScanUrl extends Command {
	public function __construct(
		private readonly LinkScanService $scanner,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:scan-url')
			->setDescription('Check the reputation of a link')
			->addArgument('url', InputArgument::REQUIRED)
			->addOption('sandbox', 's', InputOption::VALUE_NONE, 'also detonate it in the ANY.RUN sandbox');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		try {
			$scan = $this->scanner->checkNow((string)$input->getArgument('url'), (bool)$input->getOption('sandbox'));
		} catch (\Throwable $e) {
			$output->writeln('<error>' . $e->getMessage() . '</error>');
			return self::FAILURE;
		}
		$output->writeln(json_encode($scan->jsonSerialize(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
		return self::SUCCESS;
	}
}
