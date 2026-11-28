<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Imap;

final class ImapLine {
	/**
	 * @param string $text line text, literals replaced by "\0<index>\0"
	 * @param list<string> $literals
	 */
	public function __construct(
		public string $text,
		public array $literals,
	) {
	}

	/** Resolve an IMAP string token: quoted, literal placeholder or atom. */
	public function resolveString(string $token): string {
		if (preg_match('/^\x00(\d+)\x00$/', $token, $m)) {
			return $this->literals[(int)$m[1]] ?? '';
		}
		if (strlen($token) >= 2 && $token[0] === '"' && str_ends_with($token, '"')) {
			return preg_replace('/\\\\(.)/s', '$1', substr($token, 1, -1)) ?? '';
		}
		return $token;
	}
}
