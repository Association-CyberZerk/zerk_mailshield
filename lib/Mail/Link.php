<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

final class Link {
	public function __construct(
		public readonly string $url,
		/** Visible anchor text (HTML) or '' for bare text links */
		public readonly string $text,
		/** 'html' | 'text' | 'form' | 'header' */
		public readonly string $source,
		public readonly bool $looksLikeUnsubscribe = false,
	) {
	}

	public function host(): string {
		return UrlTools::host($this->url);
	}

	/**
	 * Anchor text displays a different domain than the real target
	 * (classic phishing trick: <a href="http://evil.tld">https://mabanque.fr</a>).
	 */
	public function displayMismatch(): ?string {
		if ($this->source !== 'html' || $this->text === '') {
			return null;
		}
		if (!preg_match('#(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?\s]|$)#i', trim($this->text), $m)) {
			return null;
		}
		$shown = strtolower($m[1]);
		// Only consider texts that are essentially a URL, not prose that happens to contain one
		if (strlen(trim($this->text)) > strlen($m[0]) + 30) {
			return null;
		}
		$real = $this->host();
		if ($real === '' || UrlTools::registrableDomain($shown) === UrlTools::registrableDomain($real)) {
			return null;
		}
		return $shown;
	}
}
