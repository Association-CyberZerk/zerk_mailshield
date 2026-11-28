<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

final class HeaderDecoder {
	/**
	 * Decode RFC 2047 encoded-words (=?charset?B|Q?...?=) to UTF-8.
	 */
	public static function decode(string $value): string {
		if (!str_contains($value, '=?')) {
			return Charset::toUtf8($value, 'utf-8');
		}
		// Whitespace between two adjacent encoded words must be dropped (RFC 2047 §6.2)
		$value = preg_replace('/(\?=)\s+(=\?)/', '$1$2', $value) ?? $value;
		return preg_replace_callback(
			'/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/',
			static function (array $m): string {
				$charset = preg_replace('/\*.*$/', '', $m[1]) ?? $m[1]; // strip RFC 2231 language
				if (strtoupper($m[2]) === 'B') {
					$raw = base64_decode($m[3], false) ?: '';
				} else {
					$raw = quoted_printable_decode(str_replace('_', ' ', $m[3]));
				}
				return Charset::toUtf8($raw, $charset);
			},
			$value
		) ?? $value;
	}

	/**
	 * Parse a structured header such as Content-Type into value + parameters.
	 * Supports quoted strings and RFC 2231 (name*=, name*0*=) parameters.
	 *
	 * @return array{0: string, 1: array<string, string>}
	 */
	public static function parseParams(string $header): array {
		$parts = self::splitUnquoted($header, ';');
		$value = strtolower(trim(array_shift($parts) ?? ''));
		$params = [];
		$continuations = [];
		foreach ($parts as $part) {
			$eq = strpos($part, '=');
			if ($eq === false) {
				continue;
			}
			$name = strtolower(trim(substr($part, 0, $eq)));
			$val = trim(substr($part, $eq + 1));
			if (strlen($val) >= 2 && $val[0] === '"' && str_ends_with($val, '"')) {
				$val = preg_replace('/\\\\(.)/s', '$1', substr($val, 1, -1)) ?? '';
			}
			if (preg_match('/^([^*]+)\*(\d+)(\*?)$/', $name, $m)) {
				$continuations[$m[1]][(int)$m[2]] = [$val, $m[3] === '*'];
				continue;
			}
			if (str_ends_with($name, '*')) {
				$params[substr($name, 0, -1)] = self::decodeRfc2231($val, true);
				continue;
			}
			$params[$name] = $val;
		}
		foreach ($continuations as $name => $pieces) {
			ksort($pieces);
			$charset = null;
			$joined = '';
			foreach ($pieces as $idx => [$val, $encoded]) {
				if ($encoded) {
					if ($idx === 0 && preg_match("/^([^']*)'[^']*'(.*)$/s", $val, $m)) {
						$charset = $m[1] ?: 'utf-8';
						$val = $m[2];
					}
					$joined .= rawurldecode($val);
				} else {
					$joined .= $val;
				}
			}
			$params[$name] = $charset !== null ? Charset::toUtf8($joined, $charset) : $joined;
		}
		return [$value, $params];
	}

	private static function decodeRfc2231(string $val, bool $hasCharset): string {
		if ($hasCharset && preg_match("/^([^']*)'[^']*'(.*)$/s", $val, $m)) {
			return Charset::toUtf8(rawurldecode($m[2]), $m[1] ?: 'utf-8');
		}
		return rawurldecode($val);
	}

	/**
	 * Split on a delimiter, ignoring delimiters inside double quotes.
	 *
	 * @return list<string>
	 */
	public static function splitUnquoted(string $s, string $delimiter): array {
		$out = [];
		$buf = '';
		$inQuote = false;
		$len = strlen($s);
		for ($i = 0; $i < $len; $i++) {
			$c = $s[$i];
			if ($c === '\\' && $inQuote && $i + 1 < $len) {
				$buf .= $c . $s[++$i];
				continue;
			}
			if ($c === '"') {
				$inQuote = !$inQuote;
			}
			if ($c === $delimiter && !$inQuote) {
				$out[] = $buf;
				$buf = '';
				continue;
			}
			$buf .= $c;
		}
		$out[] = $buf;
		return $out;
	}
}
