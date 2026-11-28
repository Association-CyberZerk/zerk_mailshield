<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Service\FolderMover;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class Folders extends Command {
	public function __construct(
		private readonly FolderMover $mover,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:folders')
			->setDescription('List or move folders of the shared mailbox (with their messages and sub-folders)')
			->addArgument('action', InputArgument::OPTIONAL, 'list | move', 'list')
			->addArgument('from', InputArgument::OPTIONAL, 'source folder, e.g. "Old/Alice"')
			->addArgument('to', InputArgument::OPTIONAL, 'destination, e.g. "Team/Alice"')
			->addOption('dry-run', null, InputOption::VALUE_NONE, 'show what would be done without changing anything');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		try {
			if ($input->getArgument('action') === 'move') {
				$from = (string)$input->getArgument('from');
				$to = (string)$input->getArgument('to');
				foreach ($this->mover->move($from, $to, (bool)$input->getOption('dry-run')) as $line) {
					$output->writeln(($input->getOption('dry-run') ? '[dry-run] ' : '') . $line);
				}
				return self::SUCCESS;
			}
			foreach ($this->mover->listFolders() as $f) {
				$output->writeln($f);
			}
			return self::SUCCESS;
		} catch (\Throwable $e) {
			$output->writeln('<error>' . $e->getMessage() . '</error>');
			return self::FAILURE;
		}
	}
}
