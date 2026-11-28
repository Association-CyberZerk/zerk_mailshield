<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\ParsedMessage;

/**
 * SPF / DKIM / DMARC results as stamped by the receiving server (Authentication-Results, RFC 8601).
 */
final class AuthResults {
	/** @param list<string> $dkimPassDomains */
	public function __construct(
		public readonly ?string $spf,
		public readonly ?string $dkim,
		public readonly ?string $dmarc,
		public readonly array $dkimPassDomains,
		public readonly bool $present,
	) {
	}

	/**
	 * @param string $trustedAuthServId if set, only headers from this authserv-id are trusted;
	 *                                  otherwise the top-most header (added by our provider) is used.
	 */
	public static function fromMessage(ParsedMessage $message, string $trustedAuthServId = ''): self {
		$headers = $message->rawHeaders('authentication-results');
		if ($headers === []) {
			// Some providers only stamp ARC-Authentication-Results
			$headers = array_map(
				static fn (string $h) => preg_replace('/^\s*i=\d+;\s*/', '', $h) ?? $h,
				$message->rawHeaders('arc-authentication-results'),
			);
		}
		$selected = [];
		foreach ($headers as $h) {
			$servId = strtolower(trim(explode(';', $h, 2)[0]));
			$servId = trim(explode(' ', $servId)[0]);
			if ($trustedAuthServId === '' || $servId === strtolower($trustedAuthServId)) {
				$selected[] = $h;
				if ($trustedAuthServId === '') {
					break;
				}
			}
		}
		if ($selected === []) {
			return new self(null, null, null, [], false);
		}
		$spf = $dkim = $dmarc = null;
		$dkimPass = [];
		foreach ($selected as $h) {
			$h = preg_replace('/\([^()]*\)/', '', $h) ?? $h; // drop comments
			foreach (explode(';', $h) as $clause) {
				$clause = trim($clause);
				if (!preg_match('/^(spf|dkim|dmarc)\s*=\s*([a-z]+)/i', $clause, $m)) {
					continue;
				}
				$method = strtolower($m[1]);
				$result = strtolower($m[2]);
				if ($method === 'spf') {
					$spf = self::merge($spf, $result);
				} elseif ($method === 'dmarc') {
					$dmarc = self::merge($dmarc, $result);
				} else {
					$dkim = self::merge($dkim, $result);
					if ($result === 'pass' && preg_match('/header\.(?:d|i)\s*=\s*@?([^\s;]+)/i', $clause, $dm)) {
						$domain = strtolower($dm[1]);
						$at = strrpos($domain, '@');
						$dkimPass[] = $at === false ? $domain : substr($domain, $at + 1);
					}
				}
			}
		}
		return new self($spf, $dkim, $dmarc, array_values(array_unique($dkimPass)), true);
	}

	/** Several DKIM signatures: one pass is enough. */
	private static function merge(?string $current, string $new): string {
		if ($current === 'pass' || $new === 'pass') {
			return 'pass';
		}
		return $current ?? $new;
	}

	public function dkimPassFor(string $domain): bool {
		$domain = strtolower($domain);
		foreach ($this->dkimPassDomains as $d) {
			if ($d === $domain || str_ends_with($domain, '.' . $d) || str_ends_with($d, '.' . $domain)) {
				return true;
			}
		}
		return false;
	}

	public function toArray(): array {
		return ['spf' => $this->spf, 'dkim' => $this->dkim, 'dmarc' => $this->dmarc, 'dkimDomains' => $this->dkimPassDomains];
	}
}
