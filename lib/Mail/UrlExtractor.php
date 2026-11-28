<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

final class UrlExtractor {
	public const UNSUBSCRIBE_PATTERN = '/unsubscri|d[ée]sabonn|d[ée]sinscri|d[ée]sinscription|opt[\s\-_]?out|abmelden|darse de baja|cancella(re)? iscrizione|manage (your )?(email )?preferences|g[ée]rer (mes|vos) (pr[ée]f[ée]rences|abonnements)|ne plus recevoir/i';

	private const TEXT_URL_PATTERN = '#(?:https?://|www\.)[^\s<>"\'(){}\[\]]+#i';

	/** @return list<Link> de-duplicated by URL (HTML links win over text links) */
	public static function extract(ParsedMessage $message, int $max = 500): array {
		$links = [];
		foreach ($message->htmlBodies() as $html) {
			foreach (self::fromHtml($html) as $link) {
				$links[$link->url] ??= $link;
			}
		}
		foreach ($message->textBodies() as $text) {
			foreach (self::fromText($text) as $link) {
				$links[$link->url] ??= $link;
			}
		}
		return array_slice(array_values($links), 0, $max);
	}

	/** @return list<Link> */
	public static function fromHtml(string $html): array {
		if (trim($html) === '') {
			return [];
		}
		$out = [];
		$doc = new \DOMDocument();
		$prev = libxml_use_internal_errors(true);
		$loaded = $doc->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
		libxml_clear_errors();
		libxml_use_internal_errors($prev);
		if (!$loaded) {
			return self::fromText($html);
		}
		foreach (['a' => 'href', 'area' => 'href', 'form' => 'action'] as $tag => $attr) {
			foreach ($doc->getElementsByTagName($tag) as $el) {
				/** @var \DOMElement $el */
				$href = $el->getAttribute($attr);
				$url = UrlTools::normalize($href);
				if ($url === null) {
					continue;
				}
				$text = trim(preg_replace('/\s+/u', ' ', $el->textContent) ?? '');
				if ($text === '' && $tag === 'a') {
					$text = trim($el->getAttribute('title'));
				}
				$context = $text . ' ' . $href;
				// Look at the text right before the link too: "Pour vous désabonner, <a>cliquez ici</a>"
				$context .= ' ' . self::precedingText($el, 150);
				$out[] = new Link(
					$url,
					mb_substr($text, 0, 300),
					$tag === 'form' ? 'form' : 'html',
					preg_match(self::UNSUBSCRIBE_PATTERN, $context) === 1,
				);
			}
		}
		return $out;
	}

	/** Known open-tracking endpoints (path fragments or hosts). */
	private const TRACKER_PATTERNS = [
		'#/track/open#i', '#/wf/open#i', '#/open\.php#i', '#/e2t/to/#i', '#/oo/#i', '#/tr/op/#i', '#/I0/#',
		'#/o/[A-Za-z0-9_\-]{10,}#', '#/(pixel|beacon|openrate|opened|tracking|trk)(\.gif|\.png|/|\?|$)#i',
		'#[?&](open|opened|track_open)=#i', '#mailtrack\.io#i', '#mltrk\.io#i', '#mailsuite#i', '#/imp\?#i',
	];

	/**
	 * Tracking pixels: tiny or hidden remote images, or images served by known open-tracking
	 * endpoints. Loading them tells the sender when and from where the mail was opened.
	 *
	 * @return list<array{host: string, url: string}>
	 */
	public static function trackingPixels(string $html): array {
		if (trim($html) === '' || stripos($html, '<img') === false) {
			return [];
		}
		$doc = new \DOMDocument();
		$prev = libxml_use_internal_errors(true);
		$loaded = $doc->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
		libxml_clear_errors();
		libxml_use_internal_errors($prev);
		if (!$loaded) {
			return [];
		}
		$out = [];
		foreach ($doc->getElementsByTagName('img') as $img) {
			/** @var \DOMElement $img */
			$src = UrlTools::normalize($img->getAttribute('src'));
			if ($src === null) {
				continue; // cid: inline images, data: URIs are not trackers
			}
			$w = $img->getAttribute('width');
			$h = $img->getAttribute('height');
			$style = strtolower(preg_replace('/\s+/', '', $img->getAttribute('style')) ?? '');
			$tiny = ($w !== '' && (int)$w <= 2 && $h !== '' && (int)$h <= 2)
				|| preg_match('/(^|;)(width|height|max-width|max-height):[01]px/', $style)
				|| preg_match('/display:none|visibility:hidden|opacity:0(;|$)/', $style);
			$known = false;
			foreach (self::TRACKER_PATTERNS as $p) {
				if (preg_match($p, $src)) {
					$known = true;
					break;
				}
			}
			if ($tiny || $known) {
				$host = UrlTools::host($src);
				$out[$host] ??= ['host' => $host, 'url' => mb_substr($src, 0, 300)];
			}
		}
		return array_values($out);
	}

	/** Text of the previous siblings (stopping at block boundaries), last $max characters. */
	private static function precedingText(\DOMNode $node, int $max): string {
		$text = '';
		$sibling = $node->previousSibling;
		$steps = 0;
		while ($sibling !== null && $steps < 4 && mb_strlen($text) < $max) {
			if ($sibling instanceof \DOMElement && in_array(strtolower($sibling->tagName), ['p', 'div', 'table', 'tr', 'td', 'li', 'ul', 'br', 'hr', 'h1', 'h2', 'h3', 'a'], true)) {
				break;
			}
			$text = $sibling->textContent . $text;
			$sibling = $sibling->previousSibling;
			$steps++;
		}
		return mb_substr(trim($text), -$max);
	}

	/** @return list<Link> */
	public static function fromText(string $text): array {
		$out = [];
		if (!preg_match_all(self::TEXT_URL_PATTERN, $text, $matches, PREG_OFFSET_CAPTURE)) {
			return [];
		}
		foreach ($matches[0] as [$raw, $offset]) {
			$url = UrlTools::normalize($raw);
			if ($url === null) {
				continue;
			}
			$context = substr($text, max(0, $offset - 120), 120 + strlen($raw));
			$out[] = new Link($url, '', 'text', preg_match(self::UNSUBSCRIBE_PATTERN, $context) === 1);
		}
		return $out;
	}
}
