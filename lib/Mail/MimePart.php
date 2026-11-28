<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

/**
 * One node of a parsed MIME tree.
 */
class MimePart {
	/** @var array<string, list<string>> lower-case header name => unfolded raw values */
	public array $headers = [];
	public string $contentType = 'text/plain';
	/** @var array<string, string> */
	public array $contentTypeParams = [];
	public string $disposition = '';
	/** @var array<string, string> */
	public array $dispositionParams = [];
	public string $transferEncoding = '7bit';
	/** Raw (still encoded) body */
	public string $rawBody = '';
	/** @var list<MimePart> */
	public array $children = [];
	/** Embedded message for message/rfc822 parts */
	public ?ParsedMessage $embedded = null;

	public function header(string $name): ?string {
		$name = strtolower($name);
		return $this->headers[$name][0] ?? null;
	}

	public function isMultipart(): bool {
		return str_starts_with($this->contentType, 'multipart/');
	}

	public function filename(): ?string {
		$name = $this->dispositionParams['filename'] ?? $this->contentTypeParams['name'] ?? null;
		if ($name === null || $name === '') {
			return null;
		}
		return HeaderDecoder::decode($name);
	}

	public function isAttachment(): bool {
		if ($this->isMultipart()) {
			return false;
		}
		if ($this->disposition === 'attachment') {
			return true;
		}
		if ($this->filename() !== null && !in_array($this->contentType, ['text/plain', 'text/html'], true)) {
			return true;
		}
		return $this->filename() !== null && $this->disposition !== 'inline';
	}

	/**
	 * Body after transfer decoding (binary safe, no charset conversion).
	 */
	public function decodedBody(): string {
		$enc = strtolower(trim($this->transferEncoding));
		if ($enc === 'base64') {
			$clean = preg_replace('/[^A-Za-z0-9+\/=]/', '', $this->rawBody) ?? '';
			$out = base64_decode($clean, false);
			return $out === false ? '' : $out;
		}
		if ($enc === 'quoted-printable') {
			return quoted_printable_decode($this->rawBody);
		}
		return $this->rawBody;
	}

	/**
	 * Body converted to UTF-8 text.
	 */
	public function text(): string {
		$body = $this->decodedBody();
		$charset = strtolower($this->contentTypeParams['charset'] ?? 'utf-8');
		return Charset::toUtf8($body, $charset);
	}
}
