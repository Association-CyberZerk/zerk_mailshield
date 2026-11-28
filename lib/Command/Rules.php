<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Analysis\SortRules;
use OCA\ZerkMailShield\Service\RuleApplier;
use OCA\ZerkMailShield\Service\Settings;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class Rules extends Command {
	public function __construct(
		private readonly RuleApplier $applier,
		private readonly Settings $settings,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:rules')
			->setDescription('List the sorting rules, or apply them to messages already in a folder')
			->addArgument('action', InputArgument::OPTIONAL, 'list | apply', 'list')
			->addOption('folder', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'folder(s) to process (default: the inbox)')
			->addOption('dry-run', null, InputOption::VALUE_NONE, 'show what would be moved without moving anything');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		if ($input->getArgument('action') !== 'apply') {
			foreach (SortRules::fromJson($this->settings->string('sort_rules') ?: '[]')->all() as $i => $rule) {
				$output->writeln(sprintf('%2d. %-8s contains %-20s → %s', $i + 1, $rule['field'], '"' . $rule['contains'] . '"', $rule['folder']));
			}
			return self::SUCCESS;
		}
		$dryRun = (bool)$input->getOption('dry-run');
		$folders = $input->getOption('folder') ?: [$this->settings->string('imap_inbox') ?: 'INBOX'];
		try {
			foreach ($folders as $folder) {
				$output->writeln('<info>' . $folder . '</info>');
				$res = $this->applier->apply($folder, $dryRun, static fn (string $line) => $output->writeln('  ' . $line));
				$output->writeln(sprintf('  %d message(s) checked, %d %s', $res['checked'], $res['moved'], $dryRun ? 'to move' : 'moved'));
			}
			return self::SUCCESS;
		} catch (\Throwable $e) {
			$output->writeln('<error>' . $e->getMessage() . '</error>');
			return self::FAILURE;
		}
	}
}
