<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Db\MessageMapper;
use OCA\ZerkMailShield\Imap\ImapClient;
use OCA\ZerkMailShield\Imap\ImapException;

/**
 * Moves / renames IMAP folders of the shared mailbox (with their messages and sub-folders),
 * merging into the destination when it already exists. Paths use "/" as separator and are
 * relative to the personal namespace ("VP-CTO/Steven", not "INBOX.VP-CTO.Steven").
 */
class FolderMover {
	private const PROTECTED_FLAGS = ['\\SENT', '\\TRASH', '\\DRAFTS', '\\JUNK', '\\ALL', '\\ARCHIVE', '\\FLAGGED'];
	private const PROTECTED_NAMES = ['inbox', 'sent', 'trash', 'drafts', 'junk', 'spam', 'envoyés', 'corbeille', 'brouillons', 'indésirables', 'sent items', 'deleted items'];

	private ImapClient $imap;
	/** @var array<string, array{name: string, flags: list<string>}> lower-case server name => info */
	private array $boxes = [];
	/** @var list<string> */
	private array $log = [];

	public function __construct(
		private readonly ClientFactory $clients,
		private readonly MessageMapper $messages,
	) {
	}

	/** @return list<string> human readable log */
	public function move(string $from, string $to, bool $dryRun = false): array {
		$this->log = [];
		$from = self::clean($from);
		$to = self::clean($to);
		if ($from === '' || $to === '') {
			throw new \InvalidArgumentException('Empty path');
		}
		if (mb_strtolower($from) === mb_strtolower($to)) {
			throw new \InvalidArgumentException('Source and destination are the same');
		}
		if (str_starts_with(mb_strtolower($to) . '/', mb_strtolower($from) . '/')) {
			throw new \InvalidArgumentException('A folder cannot be moved into one of its own sub-folders');
		}
		$this->imap = $this->clients->imap();
		$this->imap->connect();
		try {
			$this->reload();
			$src = $this->find($from) ?? throw new \InvalidArgumentException('Folder not found: ' . $from);
			$this->assertMovable($from, $src);
			$this->moveTree($from, $to, $dryRun);
			if (!$dryRun) {
				$this->deleteEmptyParents($from);
			}
		} finally {
			$this->imap->close();
		}
		return $this->log;
	}

	/** @return list<string> folder paths ("/"-separated) */
	public function listFolders(): array {
		$this->imap = $this->clients->imap();
		$this->imap->connect();
		try {
			$this->reload();
			$out = array_map(fn ($b) => $this->toPath($b['name']), array_values($this->boxes));
			sort($out);
			return $out;
		} finally {
			$this->imap->close();
		}
	}

	private function moveTree(string $from, string $to, bool $dryRun): void {
		$srcName = $this->find($from)['name'];
		$dst = $this->find($to);
		if ($dst === null) {
			// Simple case: rename (children follow on every mainstream server)
			$this->log[] = sprintf('Rename "%s" → "%s"', $from, $to);
			if (!$dryRun) {
				$parent = dirname(str_replace('/', DIRECTORY_SEPARATOR, $to));
				if ($parent !== '.' && $parent !== '') {
					$this->imap->ensureMailbox(str_replace(DIRECTORY_SEPARATOR, '/', $parent), array_column($this->boxes, 'name'));
				}
				$this->imap->renameMailbox($srcName, $this->serverName($to));
				$this->reload();
				foreach ($this->boxes as $b) {
					$p = $this->toPath($b['name']);
					if (mb_strtolower($p) === mb_strtolower($to) || str_starts_with(mb_strtolower($p), mb_strtolower($to) . '/')) {
						$this->imap->subscribe($b['name']);
					}
				}
				$this->messages->renameFolder($from, $to, false);
			}
			return;
		}
		// Destination exists: merge children first, then messages, then remove the source
		foreach ($this->children($from) as $child) {
			$this->moveTree($from . '/' . $child, $to . '/' . $child, $dryRun);
		}
		$this->imap->select($srcName);
		$count = count($this->imap->searchUids('ALL'));
		$this->log[] = sprintf('Merge "%s" into "%s" (%d message(s))', $from, $to, $count);
		if ($dryRun) {
			return;
		}
		$this->imap->moveAll($dst['name']);
		$this->messages->renameFolder($from, $to, true);
		$this->imap->select('INBOX');
		$this->imap->deleteMailbox($srcName);
		$this->reload();
	}

	/** Remove parents of the moved folder left without messages nor sub-folders (e.g. "VP-CTO"). */
	private function deleteEmptyParents(string $from): void {
		$parts = explode('/', $from);
		array_pop($parts);
		while ($parts !== []) {
			$path = implode('/', $parts);
			$box = $this->find($path);
			if ($box === null || $this->children($path) !== [] || $this->isProtected($path, $box)) {
				return;
			}
			$info = $this->imap->select($box['name'], true);
			if ($info['exists'] > 0) {
				return;
			}
			$this->imap->select('INBOX');
			$this->imap->deleteMailbox($box['name']);
			$this->log[] = sprintf('Delete empty folder "%s"', $path);
			$this->reload();
			array_pop($parts);
		}
	}

	private function assertMovable(string $path, array $box): void {
		if ($this->isProtected($path, $box)) {
			throw new \InvalidArgumentException('System folder, cannot be moved: ' . $path);
		}
	}

	private function isProtected(string $path, array $box): bool {
		if (in_array(mb_strtolower($path), self::PROTECTED_NAMES, true)) {
			return true;
		}
		return array_intersect(array_map('strtoupper', $box['flags']), self::PROTECTED_FLAGS) !== [];
	}

	/** @return list<string> direct child names */
	private function children(string $path): array {
		$prefix = mb_strtolower($path) . '/';
		$out = [];
		foreach ($this->boxes as $b) {
			$p = $this->toPath($b['name']);
			if (str_starts_with(mb_strtolower($p), $prefix)) {
				$rest = mb_substr($p, mb_strlen($prefix));
				if ($rest !== '' && !str_contains($rest, '/')) {
					$out[] = $rest;
				}
			}
		}
		return $out;
	}

	private function reload(): void {
		$this->boxes = [];
		foreach ($this->imap->listMailboxes() as $b) {
			$this->boxes[mb_strtolower($b['name'])] = ['name' => $b['name'], 'flags' => $b['flags']];
		}
	}

	private function find(string $path): ?array {
		$exact = $this->boxes[mb_strtolower($this->serverName($path))] ?? null;
		if ($exact !== null) {
			return $exact;
		}
		// Tolerate stray spaces in existing names (e.g. "Brevo ")
		foreach ($this->boxes as $b) {
			if (mb_strtolower(self::clean($this->toPath($b['name']))) === mb_strtolower($path)) {
				return $b;
			}
		}
		return null;
	}

	private function serverName(string $path): string {
		$delim = $this->imap->delimiter();
		$name = implode($delim, explode('/', $path));
		if (strtoupper($path) === 'INBOX') {
			return 'INBOX';
		}
		$prefix = $this->imap->personalPrefix();
		return $prefix !== '' && !str_starts_with(mb_strtolower($name), mb_strtolower($prefix)) ? $prefix . $name : $name;
	}

	private function toPath(string $serverName): string {
		$prefix = $this->imap->personalPrefix();
		if ($prefix !== '' && str_starts_with(mb_strtolower($serverName), mb_strtolower($prefix))) {
			$serverName = substr($serverName, strlen($prefix));
		}
		$delim = $this->imap->delimiter();
		return $delim === '/' ? $serverName : str_replace($delim, '/', $serverName);
	}

	private static function clean(string $path): string {
		$parts = array_filter(array_map('trim', explode('/', $path)), static fn ($p) => $p !== '');
		return implode('/', $parts);
	}
}
