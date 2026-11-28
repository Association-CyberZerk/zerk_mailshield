<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Db\Alias;
use OCA\ZerkMailShield\Db\AliasMapper;
use OCA\ZerkMailShield\Mail\Address;
use OCP\IGroupManager;
use OCP\IUserManager;

/**
 * Alias <-> people <-> folders, with request-level caching.
 */
class AliasDirectory {
	/** @var array<string, Alias>|null */
	private ?array $byAlias = null;

	public function __construct(
		private readonly AliasMapper $mapper,
		private readonly Settings $settings,
		private readonly IGroupManager $groupManager,
		private readonly IUserManager $userManager,
	) {
	}

	/** @return array<string, Alias> canonical alias => entity */
	public function all(): array {
		if ($this->byAlias === null) {
			$this->byAlias = [];
			foreach ($this->mapper->findAll() as $a) {
				$this->byAlias[Address::canonicalize($a->getAlias())] = $a;
			}
		}
		return $this->byAlias;
	}

	public function reset(): void {
		$this->byAlias = null;
	}

	/** @return list<string> */
	public function addresses(): array {
		return array_keys($this->all());
	}

	public function get(string $alias): ?Alias {
		return $this->all()[Address::canonicalize($alias)] ?? null;
	}

	/** Folder path ("/"-separated) where mail for this alias is filed. */
	public function folderFor(string $alias): string {
		$a = $this->get($alias);
		if ($a !== null && trim((string)$a->getFolder()) !== '') {
			return trim((string)$a->getFolder(), '/ ');
		}
		$root = trim($this->settings->string('people_root'), '/ ');
		$label = $a?->getLabel();
		if ($label === null || trim($label) === '') {
			$local = explode('@', $alias)[0];
			$label = ucfirst($local);
		}
		$label = str_replace(['/', '\\', '.', '*', '%'], ['-', '-', ' ', '', ''], trim($label));
		return $root === '' ? $label : $root . '/' . $label;
	}

	/** Display names used to spot CEO-fraud ("Alice Martin" writing from Gmail). */
	public function internalNames(): array {
		$names = [];
		foreach ($this->all() as $a) {
			if ($a->getLabel()) {
				$names[] = $a->getLabel();
			}
			foreach ($a->userIdList() as $uid) {
				$user = $this->userManager->get($uid);
				if ($user !== null && $user->getDisplayName() !== $uid) {
					$names[] = $user->getDisplayName();
				}
			}
		}
		return array_values(array_unique($names));
	}

	public function isAdmin(string $userId): bool {
		return $this->groupManager->isAdmin($userId);
	}

	/**
	 * Aliases a user may see. null = everything (administrators).
	 *
	 * @return list<string>|null
	 */
	public function visibleAliasesFor(string $userId): ?array {
		if ($this->isAdmin($userId)) {
			return null;
		}
		$out = [];
		foreach ($this->all() as $canonical => $a) {
			if (in_array($userId, $a->userIdList(), true)) {
				$out[] = $canonical;
			}
		}
		return $out;
	}

	/** @param list<string> $messageAliases */
	public function canSee(string $userId, array $messageAliases): bool {
		$visible = $this->visibleAliasesFor($userId);
		return $visible === null || array_intersect($visible, $messageAliases) !== [];
	}
}
