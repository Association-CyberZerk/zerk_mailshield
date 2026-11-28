<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\Link;
use OCA\ZerkMailShield\Mail\ParsedMessage;
use OCA\ZerkMailShield\Mail\UrlTools;

/**
 * Unsubscribe options of a message (RFC 2369 List-Unsubscribe, RFC 8058 one-click, body links).
 */
final class UnsubscribeInfo {
	public const METHOD_ONE_CLICK = 'one-click';
	public const METHOD_MAILTO = 'mailto';
	public const METHOD_LINK = 'link';

	/**
	 * @param list<string> $httpUrls
	 * @param list<string> $mailtos
	 * @param list<string> $bodyLinks
	 */
	public function __construct(
		public readonly array $httpUrls,
		public readonly array $mailtos,
		public readonly bool $oneClickHeader,
		public readonly bool $oneClickSigned,
		public readonly array $bodyLinks,
		public readonly string $listId,
		public readonly bool $bulkHeaders,
	) {
	}

	/**
	 * @param list<Link> $links
	 */
	public static function fromMessage(ParsedMessage $message, array $links, AuthResults $auth): self {
		$http = [];
		$mailto = [];
		foreach ($message->rawHeaders('list-unsubscribe') as $raw) {
			if (preg_match_all('/<\s*([^>]+?)\s*>/', $raw, $m)) {
				foreach ($m[1] as $uri) {
					$uri = preg_replace('/\s+/', '', $uri) ?? $uri;
					if (preg_match('#^https://#i', $uri)) {
						$http[] = $uri;
					} elseif (preg_match('#^http://#i', $uri)) {
						$http[] = $uri; // allowed but never used for one-click (RFC 8058 requires https)
					} elseif (preg_match('#^mailto:#i', $uri)) {
						$mailto[] = $uri;
					}
				}
			}
		}
		$post = strtolower($message->rawHeader('list-unsubscribe-post') ?? '');
		$oneClickHeader = str_contains(str_replace(' ', '', $post), 'list-unsubscribe=one-click')
			&& array_filter($http, static fn ($u) => str_starts_with(strtolower($u), 'https://')) !== [];

		// RFC 8058 §4: the DKIM signature must cover both headers, and must verify.
		$signed = false;
		if ($oneClickHeader) {
			foreach ($message->rawHeaders('dkim-signature') as $sig) {
				if (!preg_match('/(?:^|;)\s*h\s*=\s*([^;]+)/i', $sig, $hm)) {
					continue;
				}
				$covered = array_map(static fn ($h) => strtolower(trim($h)), explode(':', preg_replace('/\s+/', '', $hm[1]) ?? ''));
				if (!in_array('list-unsubscribe', $covered, true) || !in_array('list-unsubscribe-post', $covered, true)) {
					continue;
				}
				if (preg_match('/(?:^|;)\s*d\s*=\s*([^;\s]+)/i', $sig, $dm) && $auth->dkimPassFor($dm[1])) {
					$signed = true;
					break;
				}
			}
		}

		$body = [];
		foreach ($links as $link) {
			if ($link->looksLikeUnsubscribe && $link->source !== 'form') {
				$body[] = $link->url;
			}
		}

		$listId = trim($message->header('list-id') ?? '');
		if (preg_match('/<([^>]+)>/', $listId, $lm)) {
			$listId = $lm[1];
		}
		$precedence = strtolower($message->rawHeader('precedence') ?? '');
		$bulk = in_array($precedence, ['bulk', 'list', 'junk'], true)
			|| $message->rawHeader('list-id') !== null
			|| $message->rawHeader('x-campaign') !== null
			|| $message->rawHeader('x-mailgun-tag') !== null
			|| $message->rawHeader('feedback-id') !== null
			|| $message->rawHeader('x-sg-eid') !== null
			|| $message->rawHeader('x-mc-user') !== null;

		return new self(
			array_values(array_unique($http)),
			array_values(array_unique($mailto)),
			$oneClickHeader,
			$signed,
			array_slice(array_values(array_unique($body)), 0, 5),
			$listId,
			$bulk,
		);
	}

	public function isNewsletter(): bool {
		return $this->httpUrls !== [] || $this->mailtos !== [] || ($this->bulkHeaders && $this->bodyLinks !== []);
	}

	/** Best automatic method, or null when the user has to click a link manually. */
	public function bestMethod(): ?string {
		if ($this->oneClickHeader && $this->oneClickSigned) {
			return self::METHOD_ONE_CLICK;
		}
		if ($this->mailtos !== []) {
			return self::METHOD_MAILTO;
		}
		if ($this->httpUrls !== [] || $this->bodyLinks !== []) {
			return self::METHOD_LINK;
		}
		return null;
	}

	public function oneClickUrl(): ?string {
		foreach ($this->httpUrls as $u) {
			if (str_starts_with(strtolower($u), 'https://')) {
				return $u;
			}
		}
		return null;
	}

	public function manualUrl(): ?string {
		return $this->httpUrls[0] ?? $this->bodyLinks[0] ?? null;
	}

	/** @return list<string> URLs that must never be sent to third-party scanners (they carry personal tokens) */
	public function privateUrls(): array {
		return array_values(array_unique(array_merge($this->httpUrls, $this->bodyLinks)));
	}

	public function toArray(): array {
		return [
			'http' => $this->httpUrls,
			'mailto' => $this->mailtos,
			'oneClick' => $this->oneClickHeader && $this->oneClickSigned,
			'oneClickHeader' => $this->oneClickHeader,
			'body' => $this->bodyLinks,
			'listId' => $this->listId,
			'method' => $this->bestMethod(),
		];
	}

	public static function fromArray(array $a): self {
		return new self(
			$a['http'] ?? [],
			$a['mailto'] ?? [],
			(bool)($a['oneClickHeader'] ?? false),
			(bool)($a['oneClick'] ?? false),
			$a['body'] ?? [],
			(string)($a['listId'] ?? ''),
			true,
		);
	}

	public static function hostOf(string $url): string {
		return UrlTools::host($url);
	}
}
