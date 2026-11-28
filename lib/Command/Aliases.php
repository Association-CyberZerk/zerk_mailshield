<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Command;

use OCA\ZerkMailShield\Db\AliasMapper;
use OCA\ZerkMailShield\Service\AliasDirectory;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class Aliases extends Command {
	public function __construct(
		private readonly AliasMapper $mapper,
		private readonly AliasDirectory $directory,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('mailshield:aliases')
			->setDescription('List, add or remove aliases (address → people and folder)')
			->addArgument('action', InputArgument::OPTIONAL, 'list | set | remove', 'list')
			->addArgument('alias', InputArgument::OPTIONAL, 'alias address')
			->addOption('user', 'u', InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Nextcloud user who can see this alias (repeatable)')
			->addOption('label', null, InputOption::VALUE_REQUIRED, 'display name, e.g. "Alice"')
			->addOption('folder', null, InputOption::VALUE_REQUIRED, 'IMAP folder, e.g. "Team/Alice"');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$action = (string)$input->getArgument('action');
		$alias = strtolower(trim((string)$input->getArgument('alias')));
		if (in_array($action, ['set', 'remove'], true)) {
			if ($alias === '') {
				$output->writeln('<error>Missing alias address</error>');
				return self::INVALID;
			}
			$rows = array_values(array_filter(
				array_map(static fn ($a) => $a->jsonSerialize(), $this->mapper->findAll()),
				static fn ($row) => $row['alias'] !== $alias,
			));
			if ($action === 'set') {
				$rows[] = [
					'alias' => $alias,
					'label' => $input->getOption('label') ?? '',
					'folder' => $input->getOption('folder') ?? '',
					'userIds' => $input->getOption('user') ?: [],
				];
			}
			$this->mapper->replaceAll($rows);
			$this->directory->reset();
		}
		$table = new Table($output);
		$table->setHeaders(['Alias', 'Name', 'Folder', 'Users']);
		foreach ($this->mapper->findAll() as $a) {
			$table->addRow([$a->getAlias(), $a->getLabel() ?? '', $this->directory->folderFor($a->getAlias()), implode(', ', $a->userIdList())]);
		}
		$table->render();
		return self::SUCCESS;
	}
}
