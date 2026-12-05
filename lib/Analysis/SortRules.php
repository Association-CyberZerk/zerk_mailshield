<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\ParsedMessage;

/**
 * Admin-defined filing rules: "sender contains @ovh.com → Partenaires/OVH".
 * Matching is case-insensitive "contains"; the first matching rule wins.
 */
final class SortRules {
	public const FIELDS = ['from', 'subject', 'to', 'any'];

	/** @param list<array{field: string, contains: string, folder: string}> $rules */
	public function __construct(
		private readonly array $rules,
	) {
	}

	public static function fromJson(string $json): self {
		$data = json_decode($json, true);
		return new self(is_array($data) ? self::sanitize($data) : []);
	}

	/** @return list<array{field: string, contains: string, folder: string}> */
	public static function sanitize(array $rows): array {
		$out = [];
		foreach ($rows as $row) {
			if (!is_array($row)) {
				continue;
			}
			$field = in_array($row['field'] ?? '', self::FIELDS, true) ? $row['field'] : 'from';
			$contains = trim((string)($row['contains'] ?? ''));
			$folder = trim(str_replace('\\', '/', preg_replace('/[\x00-\x1f\x7f]/', '', (string)($row['folder'] ?? '')) ?? ''), '/ ');
			if ($contains === '' || $folder === '' || strtoupper($folder) === 'INBOX') {
				continue;
			}
			$out[] = ['field' => $field, 'contains' => mb_substr($contains, 0, 200), 'folder' => mb_substr($folder, 0, 200)];
		}
		return $out;
	}

	/** @return list<array{field: string, contains: string, folder: string}> */
	public function all(): array {
		return $this->rules;
	}

	/** Folder of the first matching rule, or null. */
	public function match(ParsedMessage $m): ?string {
		if ($this->rules === []) {
			return null;
		}
		$from = $m->from();
		$haystacks = [
			'from' => mb_strtolower(($from?->name ?? '') . ' <' . ($from?->email ?? '') . '>'),
			'subject' => mb_strtolower($m->subject()),
			'to' => mb_strtolower(implode(' ', array_map(static fn ($a) => $a->email, array_merge($m->addresses('to'), $m->addresses('cc'))))),
		];
		$haystacks['any'] = implode("\n", $haystacks);
		foreach ($this->rules as $rule) {
			$needle = mb_strtolower($rule['contains']);
			$hay = $haystacks[$rule['field']] ?? '';
			// "@ovh.com" must match the domain exactly, including sub-domains, not "@ovh.com.evil.tld"
			if (str_starts_with($needle, '@') && $rule['field'] === 'from') {
				$domain = substr($needle, 1);
				$fromDomain = $from?->domain() ?? '';
				if ($fromDomain === $domain || str_ends_with($fromDomain, '.' . $domain)) {
					return $rule['folder'];
				}
				continue;
			}
			if ($needle !== '' && str_contains($hay, $needle)) {
				return $rule['folder'];
			}
		}
		return null;
	}
}
