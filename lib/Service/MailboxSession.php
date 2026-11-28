<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Imap\ImapClient;

/**
 * One connection to the shared mailbox, with folder name resolution.
 *
 * Folder paths are written with "/" by administrators ("Team/Alice"); on the server they may
 * live under a namespace prefix ("INBOX.Team.Alice") and differ in case.
 */
class MailboxSession {
	/** @var array<string, string> path => server name */
	private array $resolved = [];
	/** @var list<string>|null */
	private ?array $existing = null;

	public function __construct(
		public readonly ImapClient $imap,
	) {
	}

	/** Server name of a folder, created (with its parents) when missing. */
	public function folder(string $path): string {
		if (strtoupper($path) === 'INBOX') {
			return 'INBOX';
		}
		if (!isset($this->resolved[$path])) {
			$existing = $this->find($path);
			if ($existing === null) {
				$existing = $this->imap->ensureMailbox($path, $this->existing());
				$this->existing[] = $existing;
			}
			$this->resolved[$path] = $existing;
		}
		return $this->resolved[$path];
	}

	/** Server name of an existing folder (case-insensitive), or null. */
	public function find(string $path): ?string {
		$wanted = mb_strtolower($this->serverName($path));
		foreach ($this->existing() as $name) {
			if (mb_strtolower($name) === $wanted) {
				return $name;
			}
		}
		return null;
	}

	public function serverName(string $path): string {
		if (strtoupper($path) === 'INBOX') {
			return 'INBOX';
		}
		$name = implode($this->imap->delimiter(), explode('/', trim($path, '/')));
		$prefix = $this->imap->personalPrefix();
		return $prefix !== '' && !str_starts_with(mb_strtolower($name), mb_strtolower($prefix)) ? $prefix . $name : $name;
	}

	/** @return list<array{name: string, delimiter: string, flags: list<string>}> */
	public function mailboxes(): array {
		$boxes = $this->imap->listMailboxes();
		$this->existing = array_column($boxes, 'name');
		return $boxes;
	}

	/** @return list<string> */
	private function existing(): array {
		return $this->existing ??= array_column($this->imap->listMailboxes(), 'name');
	}

	public function close(): void {
		$this->imap->close();
	}
}
