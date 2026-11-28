<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

final class UrlTools {
	/** Second-level public suffixes common in our context (FR/EU + big ones). */
	private const MULTI_SUFFIXES = [
		'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'ne.jp',
		'com.br', 'com.mx', 'com.ar', 'com.tr', 'com.cn', 'com.hk', 'com.sg', 'co.in', 'co.za', 'co.kr',
		'gouv.fr', 'asso.fr', 'nom.fr', 'com.fr', 'tm.fr', 'presse.fr', 'gov.fr', 'ac.be', 'co.il',
		'github.io', 'gitlab.io', 'herokuapp.com', 'azurewebsites.net', 'cloudfront.net', 'web.app',
		'firebaseapp.com', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'blogspot.com',
		'sharepoint.com', 'r2.dev', 'onrender.com', 'glitch.me', 'repl.co', 'ngrok.io', 'ngrok-free.app',
	];

	public const SHORTENERS = [
		'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
		'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc', 'bl.ink', 'lnkd.in', 's.id', 'v.gd', 'qrco.de', 'shorturl.asia',
	];

	/** TLDs heavily abused for phishing/spam. */
	public const SUSPICIOUS_TLDS = [
		'zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'rest', 'cam',
		'icu', 'monster', 'cyou', 'sbs', 'cfd', 'lol', 'quest', 'buzz', 'support', 'live', 'shop', 'bond', 'beauty',
	];

	/** Query parameters that typically carry secrets or personal identifiers. */
	private const SENSITIVE_PARAMS = [
		'token', 'access_token', 'auth', 'key', 'apikey', 'api_key', 'sig', 'signature', 'code', 'password', 'pass',
		'pwd', 'secret', 'session', 'sid', 'email', 'mail', 'e', 'uid', 'user', 'login', 'reset', 'otp', 'jwt',
		'x-amz-signature', 'x-amz-credential', 'hash', 'h', 'ticket', 'unsubscribe', 'u',
	];

	public static function normalize(string $url): ?string {
		$url = trim(html_entity_decode($url, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
		$url = trim($url, " \t\n\r\0\x0B\"'<>");
		$url = rtrim($url, '.,;:!?)]}*');
		if ($url === '') {
			return null;
		}
		if (preg_match('#^www\.#i', $url)) {
			$url = 'http://' . $url;
		}
		if (str_starts_with($url, '//')) {
			$url = 'https:' . $url;
		}
		if (!preg_match('#^https?://#i', $url)) {
			return null;
		}
		$parts = parse_url($url);
		if ($parts === false || !isset($parts['host']) || $parts['host'] === '') {
			return null;
		}
		$scheme = strtolower($parts['scheme'] ?? 'http');
		$host = strtolower($parts['host']);
		$out = $scheme . '://';
		if (isset($parts['user'])) {
			$out .= $parts['user'] . (isset($parts['pass']) ? ':' . $parts['pass'] : '') . '@';
		}
		$out .= $host;
		if (isset($parts['port'])) {
			$out .= ':' . $parts['port'];
		}
		$out .= $parts['path'] ?? '/';
		if (isset($parts['query']) && $parts['query'] !== '') {
			$out .= '?' . $parts['query'];
		}
		return $out; // fragment dropped on purpose
	}

	public static function host(string $url): string {
		$host = parse_url($url, PHP_URL_HOST);
		return is_string($host) ? strtolower(trim($host, '[]')) : '';
	}

	public static function isIp(string $host): bool {
		$host = trim($host, '[]');
		return filter_var($host, FILTER_VALIDATE_IP) !== false || preg_match('/^\d+$/', $host) === 1 || preg_match('/^0x[0-9a-f]+$/i', $host) === 1;
	}

	public static function registrableDomain(string $host): string {
		$host = strtolower(rtrim($host, '.'));
		if ($host === '' || self::isIp($host)) {
			return $host;
		}
		$labels = explode('.', $host);
		$n = count($labels);
		if ($n <= 2) {
			return $host;
		}
		$lastTwo = $labels[$n - 2] . '.' . $labels[$n - 1];
		if (in_array($lastTwo, self::MULTI_SUFFIXES, true)) {
			return $labels[$n - 3] . '.' . $lastTwo;
		}
		return $lastTwo;
	}

	public static function tld(string $host): string {
		$pos = strrpos($host, '.');
		return $pos === false ? '' : strtolower(substr($host, $pos + 1));
	}

	public static function isPunycode(string $host): bool {
		foreach (explode('.', $host) as $label) {
			if (str_starts_with($label, 'xn--')) {
				return true;
			}
		}
		return preg_match('/[^\x00-\x7F]/', $host) === 1;
	}

	public static function isShortener(string $host): bool {
		return in_array(preg_replace('/^www\./', '', $host), self::SHORTENERS, true);
	}

	public static function hasCredentials(string $url): bool {
		return parse_url($url, PHP_URL_USER) !== null;
	}

	public static function hasSensitiveQuery(string $url, array $extraNeedles = []): bool {
		$query = parse_url($url, PHP_URL_QUERY);
		$path = (string)parse_url($url, PHP_URL_PATH);
		$haystack = strtolower(rawurldecode((string)$query . ' ' . $path));
		foreach ($extraNeedles as $needle) {
			if ($needle !== '' && str_contains($haystack, strtolower($needle))) {
				return true;
			}
		}
		if (!is_string($query) || $query === '') {
			// Long opaque path segments are often tokens too
			return preg_match('#/[A-Za-z0-9_\-]{40,}#', $path) === 1;
		}
		parse_str($query, $params);
		foreach (array_keys($params) as $name) {
			if (in_array(strtolower((string)$name), self::SENSITIVE_PARAMS, true)) {
				return true;
			}
		}
		return preg_match('/[A-Za-z0-9_\-]{40,}/', $query) === 1;
	}

	/**
	 * Destination URL embedded in a tracking/redirect link, e.g.
	 * https://x.awstrack.me/L0/https:%2F%2Fui.awin.com%2F/1/… or https://t.co/r?url=https%3A%2F%2Fsite.fr
	 */
	public static function embeddedTarget(string $url): ?string {
		$host = self::host($url);
		$rest = substr($url, (int)strpos($url, $host) + strlen($host));
		$decoded = $rest;
		for ($i = 0; $i < 3 && preg_match('/%(25)*(3A|2F)/i', $decoded); $i++) {
			$decoded = rawurldecode($decoded);
		}
		if (!preg_match('#https?:/{1,2}([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})#i', $decoded, $m)) {
			return null;
		}
		$target = 'https://' . strtolower($m[1]) . '/';
		return self::host($target) !== $host ? $target : null;
	}

	/** Is $host equal to, or a sub-domain of, one of $domains? */
	public static function hostMatches(string $host, array $domains): bool {
		$host = strtolower($host);
		foreach ($domains as $d) {
			$d = strtolower(trim($d));
			if ($d === '') {
				continue;
			}
			if ($host === $d || str_ends_with($host, '.' . $d)) {
				return true;
			}
		}
		return false;
	}
}
