<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Service\DiagnosticsService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class Check extends Command {
	public function __construct(
		private readonly DiagnosticsService $diagnostics,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:check')
			->setDescription('Test the IMAP, SMTP, VirusTotal, URLhaus and ANY.RUN connections')
			->addArgument('services', InputArgument::IS_ARRAY, 'imap smtp virustotal urlhaus anyrun (all by default)');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$services = $input->getArgument('services') ?: DiagnosticsService::SERVICES;
		$ok = true;
		foreach ($services as $service) {
			$res = $this->diagnostics->test($service);
			$output->writeln(sprintf('%s %-11s %s', $res['ok'] ? '<info>✔</info>' : '<error>✘</error>', $service, $res['message']));
			if ($output->isVerbose()) {
				foreach ($res['details']['folders'] ?? [] as $folder) {
					$output->writeln('    • ' . $folder);
				}
			}
			$ok = $ok && $res['ok'];
		}
		return $ok ? self::SUCCESS : self::FAILURE;
	}
}
