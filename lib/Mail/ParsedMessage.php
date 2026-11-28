<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

/**
 * A parsed RFC 5322 message with convenient accessors.
 */
class ParsedMessage {
	public function __construct(
		public readonly MimePart $root,
		public readonly int $rawSize,
	) {
	}

	/** First raw (undecoded) value of a header. */
	public function rawHeader(string $name): ?string {
		return $this->root->header($name);
	}

	/** @return list<string> all raw values of a header, top-most first */
	public function rawHeaders(string $name): array {
		return $this->root->headers[strtolower($name)] ?? [];
	}

	public function header(string $name): ?string {
		$raw = $this->rawHeader($name);
		return $raw === null ? null : trim(HeaderDecoder::decode($raw));
	}

	public function subject(): string {
		return $this->header('subject') ?? '';
	}

	public function messageId(): string {
		$id = trim($this->rawHeader('message-id') ?? '');
		return trim($id, '<> ');
	}

	/** @return list<Address> */
	public function addresses(string $header): array {
		$out = [];
		foreach ($this->rawHeaders($header) as $raw) {
			foreach (AddressParser::parse($raw) as $address) {
				$out[] = $address;
			}
		}
		return $out;
	}

	public function from(): ?Address {
		return $this->addresses('from')[0] ?? null;
	}

	public function date(): ?\DateTimeImmutable {
		$raw = $this->rawHeader('date');
		if ($raw === null) {
			return null;
		}
		$raw = preg_replace('/\s*\(.*\)\s*$/', '', trim($raw)) ?? $raw;
		try {
			return new \DateTimeImmutable($raw);
		} catch (\Exception) {
			return null;
		}
	}

	/** @return list<MimePart> every leaf part, depth first, including parts of embedded messages */
	public function leaves(): array {
		$out = [];
		$walk = static function (MimePart $part) use (&$walk, &$out): void {
			if ($part->isMultipart()) {
				foreach ($part->children as $child) {
					$walk($child);
				}
				return;
			}
			$out[] = $part;
			if ($part->embedded !== null) {
				$walk($part->embedded->root);
			}
		};
		$walk($this->root);
		return $out;
	}

	/** @return list<string> UTF-8 text/plain bodies (not attachments) */
	public function textBodies(): array {
		$out = [];
		foreach ($this->leaves() as $part) {
			if ($part->contentType === 'text/plain' && !$part->isAttachment()) {
				$out[] = $part->text();
			}
		}
		return $out;
	}

	/** @return list<string> UTF-8 text/html bodies (not attachments) */
	public function htmlBodies(): array {
		$out = [];
		foreach ($this->leaves() as $part) {
			if ($part->contentType === 'text/html' && !$part->isAttachment()) {
				$out[] = $part->text();
			}
		}
		return $out;
	}

	/** @return list<MimePart> */
	public function attachments(): array {
		return array_values(array_filter($this->leaves(), static fn (MimePart $p) => $p->isAttachment()));
	}

	/** Plain text approximation of the whole body, for keyword heuristics. */
	public function plainText(): string {
		$texts = $this->textBodies();
		if ($texts === []) {
			foreach ($this->htmlBodies() as $html) {
				$texts[] = html_entity_decode(strip_tags(preg_replace('#<(style|script)[^>]*>.*?</\1>#si', ' ', $html) ?? $html), ENT_QUOTES | ENT_HTML5, 'UTF-8');
			}
		}
		return implode("\n", $texts);
	}
}
