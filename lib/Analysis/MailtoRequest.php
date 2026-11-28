<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\UrlTools;

/**
 * A "mailto:" unsubscribe request that is safe to send from the shared mailbox.
 *
 * The List-Unsubscribe header is written by the sender, so it must not be able to make us
 * send arbitrary mail on its behalf:
 *  - the recipient must belong to a domain that authenticated the message (a DKIM signature
 *    that verified, or the From domain when DMARC passed), so the request can only go back
 *    to the sender itself;
 *  - the body is always fixed, and the subject is only kept when it is a short, single-line
 *    keyword such as "unsubscribe" or a list token.
 */
final class MailtoRequest {
	public const BODY = 'unsubscribe';
	private const DEFAULT_SUBJECT = 'unsubscribe';

	private function __construct(
		public readonly string $to,
		public readonly string $subject,
	) {
	}

	/**
	 * @param array{dmarc?: ?string, dkimDomains?: list<string>} $auth authentication results of the message
	 * @throws \InvalidArgumentException when the request must not be sent
	 */
	public static function fromUri(string $uri, string $fromEmail, array $auth): self {
		if (!preg_match('/^mailto:/i', $uri)) {
			throw new \InvalidArgumentException('not a mailto URI');
		}
		$parts = parse_url($uri);
		$to = rawurldecode((string)($parts['path'] ?? ''));
		if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
			throw new \InvalidArgumentException('invalid mailto address');
		}
		$toDomain = UrlTools::registrableDomain(substr($to, strrpos($to, '@') + 1));
		if (!in_array($toDomain, self::authenticatedDomains($fromEmail, $auth), true)) {
			throw new \InvalidArgumentException(sprintf('mailto address %s does not belong to the authenticated sender', $to));
		}
		parse_str((string)($parts['query'] ?? ''), $query);
		$subject = trim((string)(array_change_key_case($query, CASE_LOWER)['subject'] ?? ''));
		if (!preg_match('~^[A-Za-z0-9 ._:+=@#/-]{1,100}$~', $subject)) {
			$subject = self::DEFAULT_SUBJECT;
		}
		return new self($to, $subject);
	}

	/** @return list<string> */
	private static function authenticatedDomains(string $fromEmail, array $auth): array {
		$domains = [];
		foreach ($auth['dkimDomains'] ?? [] as $domain) {
			$domains[] = UrlTools::registrableDomain((string)$domain);
		}
		$at = strrpos($fromEmail, '@');
		if (($auth['dmarc'] ?? null) === 'pass' && $at !== false) {
			$domains[] = UrlTools::registrableDomain(substr($fromEmail, $at + 1));
		}
		return array_values(array_unique(array_filter($domains)));
	}
}
