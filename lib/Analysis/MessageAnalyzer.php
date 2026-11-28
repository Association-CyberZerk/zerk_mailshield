<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\Link;
use OCA\ZerkMailShield\Mail\MimeParser;
use OCA\ZerkMailShield\Mail\UrlExtractor;
use OCA\ZerkMailShield\Mail\UrlTools;

/**
 * Pure analysis step: everything that can be computed from the message itself.
 */
final class MessageAnalyzer {
	/** Domains we never bother scanning (huge, well-known infrastructure). */
	public const DEFAULT_TRUSTED_LINK_DOMAINS = [
		'google.com', 'gstatic.com', 'googleapis.com', 'youtube.com', 'microsoft.com', 'office.com', 'live.com',
		'apple.com', 'linkedin.com', 'facebook.com', 'instagram.com', 'x.com', 'twitter.com', 'w3.org',
		'schema.org', 'gravatar.com', 'wikipedia.org', 'gouv.fr', 'service-public.fr', 'nextcloud.com',
	];

	/**
	 * @param list<string> $aliases
	 * @param list<string> $internalDomains
	 * @param list<string> $trustedLinkDomains
	 */
	public function __construct(
		private readonly array $aliases,
		private readonly string $mainAddress,
		private readonly array $internalDomains,
		private readonly array $trustedLinkDomains,
		private readonly string $trustedAuthServId = '',
		private readonly int $maxUrlsPerMessage = 8,
		private readonly int $maxDomainsPerMessage = 10,
	) {
	}

	public function analyze(string $raw): Analysis {
		$message = MimeParser::parse($raw);
		$links = UrlExtractor::extract($message);
		$auth = AuthResults::fromMessage($message, $this->trustedAuthServId);
		$unsub = UnsubscribeInfo::fromMessage($message, $links, $auth);
		$recipients = (new RecipientResolver($this->aliases, $this->mainAddress))->resolve($message);
		$dmarc = DmarcReport::fromMessage($message);

		$private = $unsub->privateUrls();
		[$urls, $domains] = $this->selectScanTargets($links, $private);

		$trackers = [];
		foreach ($message->htmlBodies() as $html) {
			foreach (UrlExtractor::trackingPixels($html) as $t) {
				$trackers[$t['host']] ??= $t;
			}
		}

		return new Analysis($message, $links, $auth, $unsub, $recipients, $dmarc, $urls, $domains, $private, array_values($trackers), self::files($message));
	}

	/**
	 * Attachments to check by SHA-256 (never uploaded). Pictures, calendar invites and
	 * signatures are skipped: they are not a malware vector worth the API quota.
	 *
	 * @return list<array{name: string, sha256: string, size: int, type: string}>
	 */
	public static function files(\OCA\ZerkMailShield\Mail\ParsedMessage $message, int $max = 5): array {
		$out = [];
		foreach ($message->attachments() as $att) {
			$type = $att->contentType;
			if (str_starts_with($type, 'image/') || in_array($type, ['text/calendar', 'application/pkcs7-signature', 'application/x-pkcs7-signature', 'application/pgp-signature', 'application/pgp-keys'], true)) {
				continue;
			}
			$body = $att->decodedBody();
			if (strlen($body) < 256) {
				continue;
			}
			$sha = hash('sha256', $body);
			$out[$sha] ??= ['name' => mb_substr($att->filename() ?? '(sans nom)', 0, 200), 'sha256' => $sha, 'size' => strlen($body), 'type' => $type];
			if (count($out) >= $max) {
				break;
			}
		}
		return array_values($out);
	}

	/**
	 * Newsletters contain dozens of unique tracking links: scanning every one would burn the
	 * VirusTotal quota. We look up every distinct domain, and the full URL only for the links
	 * that look the most suspicious.
	 *
	 * @param list<Link> $links
	 * @param list<string> $private
	 * @return array{0: list<string>, 1: list<string>}
	 */
	public function selectScanTargets(array $links, array $private): array {
		$candidates = [];
		$domains = [];
		$skip = array_merge($this->internalDomains, $this->trustedLinkDomains);
		foreach ($links as $link) {
			$host = $link->host();
			if ($host === '' || UrlTools::hostMatches($host, $skip)) {
				continue;
			}
			$reg = UrlTools::registrableDomain($host);
			// Tracking redirect (awstrack.me, sendgrid, mailchimp…): check the real destination
			// rather than the e-mailing provider's shared tracking domain
			$target = UrlTools::embeddedTarget($link->url);
			if ($target === null) {
				$domains[$reg] = ($domains[$reg] ?? 0) + 1;
			} else {
				$targetHost = UrlTools::host($target);
				if ($targetHost !== '' && !UrlTools::hostMatches($targetHost, $skip)) {
					$treg = UrlTools::registrableDomain($targetHost);
					$domains[$treg] = ($domains[$treg] ?? 0) + 1;
				}
			}
			if (in_array($link->url, $private, true) || $link->looksLikeUnsubscribe) {
				continue;
			}
			$priority = 0;
			$priority += $link->displayMismatch() !== null ? 5 : 0;
			$priority += UrlTools::isIp($host) ? 4 : 0;
			$priority += UrlTools::isPunycode($host) ? 3 : 0;
			$priority += UrlTools::isShortener($host) ? 3 : 0;
			$priority += UrlTools::hasCredentials($link->url) ? 4 : 0;
			$priority += $link->source === 'form' ? 4 : 0;
			$priority += in_array(UrlTools::tld($host), UrlTools::SUSPICIOUS_TLDS, true) ? 2 : 0;
			$priority += preg_match('#\.(exe|scr|zip|rar|7z|iso|img|js|vbs|hta|msi|apk|html?|docm|xlsm)(\?|$)#i', $link->url) ? 4 : 0;
			$priority += preg_match('#(log-?in|sign-?in|verify|account|compte|password|secure|webscr|wp-|\.php)#i', $link->url) ? 2 : 0;
			// Links carrying a per-recipient token are unique: VirusTotal never knows them and we
			// never submit them, so a full-URL lookup would only burn quota. Their domain (and the
			// embedded destination) is checked instead, unless the link itself looks fishy.
			if ($priority === 0 && ($target !== null || UrlTools::hasSensitiveQuery($link->url))) {
				continue;
			}
			// Visible links (button text) matter more than invisible tracking pixels
			$priority += $link->text !== '' ? 1 : 0;
			$candidates[$link->url] = max($candidates[$link->url] ?? 0, $priority);
		}
		arsort($candidates);
		arsort($domains);
		// Always keep the top links, even with priority 0, so a plain "click here" still gets checked
		$urls = array_slice(array_keys($candidates), 0, $this->maxUrlsPerMessage);
		return [
			array_values(array_map('strval', $urls)),
			array_values(array_map('strval', array_slice(array_keys($domains), 0, $this->maxDomainsPerMessage))),
		];
	}
}
