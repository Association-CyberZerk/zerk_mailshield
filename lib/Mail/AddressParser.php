<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

/**
 * Tolerant parser for RFC 5322 address lists:
 *   "Doe, John" <john@example.com>, jane@example.com (Jane), Team: a@x.fr, b@x.fr;
 */
final class AddressParser {
	/** @return list<Address> */
	public static function parse(string $raw): array {
		$raw = str_replace(["\r", "\n"], ' ', $raw);
		$out = [];
		foreach (self::splitList($raw) as $item) {
			$item = trim($item);
			if ($item === '') {
				continue;
			}
			$address = self::parseOne($item);
			if ($address !== null) {
				$out[] = $address;
			}
		}
		return $out;
	}

	private static function parseOne(string $item): ?Address {
		$comment = '';
		if (preg_match('/\(([^()"]*)\)\s*$/', $item, $m)) {
			$comment = trim($m[1]);
			$item = trim(substr($item, 0, -strlen($m[0])));
		}
		if (preg_match('/^(.*)<([^<>]*)>\s*$/s', $item, $m)) {
			$name = trim($m[1]);
			$email = trim($m[2]);
		} else {
			$name = '';
			$email = trim($item);
		}
		if (strlen($name) >= 2 && $name[0] === '"' && str_ends_with($name, '"')) {
			$name = preg_replace('/\\\\(.)/s', '$1', substr($name, 1, -1)) ?? '';
		}
		$name = trim(HeaderDecoder::decode($name));
		if ($name === '' && $comment !== '') {
			$name = HeaderDecoder::decode($comment);
		}
		$email = trim($email, " \t'\"");
		if (!preg_match('/^[^@\s]+@[^@\s]+$/', $email)) {
			return null;
		}
		return new Address($name, strtolower($email));
	}

	/**
	 * Split on ',' and ';' outside quotes/angles/comments. A ':' outside those
	 * starts a group ("Team: a@x, b@x;"), so the group label is dropped.
	 *
	 * @return list<string>
	 */
	private static function splitList(string $s): array {
		$out = [];
		$buf = '';
		$inQuote = false;
		$angle = 0;
		$paren = 0;
		$len = strlen($s);
		for ($i = 0; $i < $len; $i++) {
			$c = $s[$i];
			if ($c === '\\' && $i + 1 < $len) {
				$buf .= $c . $s[++$i];
				continue;
			}
			if ($c === '"' && $paren === 0 && $angle === 0) {
				$inQuote = !$inQuote;
			} elseif (!$inQuote) {
				if ($c === '<') {
					$angle++;
				} elseif ($c === '>') {
					$angle = max(0, $angle - 1);
				} elseif ($c === '(') {
					$paren++;
				} elseif ($c === ')') {
					$paren = max(0, $paren - 1);
				} elseif ($angle === 0 && $paren === 0) {
					if ($c === ':') {
						$buf = '';
						continue;
					}
					if ($c === ',' || $c === ';') {
						$out[] = $buf;
						$buf = '';
						continue;
					}
				}
			}
			$buf .= $c;
		}
		$out[] = $buf;
		return $out;
	}
}
