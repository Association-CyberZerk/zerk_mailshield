<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\Address;
use OCA\ZerkMailShield\Mail\Link;
use OCA\ZerkMailShield\Mail\ParsedMessage;
use OCA\ZerkMailShield\Mail\UrlTools;

/**
 * Explainable rule-based scoring. Every point added comes with a human readable reason
 * so users understand why a message was flagged.
 */
final class SpamScorer {
	public const FREEMAIL = [
		'gmail.com', 'googlemail.com', 'outlook.com', 'outlook.fr', 'hotmail.com', 'hotmail.fr', 'live.com', 'live.fr',
		'msn.com', 'yahoo.com', 'yahoo.fr', 'ymail.com', 'aol.com', 'gmx.com', 'gmx.fr', 'gmx.de', 'proton.me',
		'protonmail.com', 'icloud.com', 'me.com', 'mail.com', 'laposte.net', 'orange.fr', 'wanadoo.fr', 'free.fr',
		'sfr.fr', 'neuf.fr', 'bbox.fr', 'yandex.com', 'yandex.ru', 'mail.ru', 'zoho.com', 'tutanota.com', 'web.de',
	];

	private const EXECUTABLE_EXT = [
		'exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'msi', 'msp',
		'ps1', 'psm1', 'jar', 'lnk', 'reg', 'cpl', 'dll', 'apk', 'appx', 'msix', 'scf', 'url', 'iqy', 'slk', 'xll',
		'chm', 'gadget', 'application', 'sys', 'one',
	];
	private const DISK_IMAGE_EXT = ['iso', 'img', 'vhd', 'vhdx'];
	private const MACRO_EXT = ['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'sldm'];
	private const HTML_EXT = ['html', 'htm', 'shtml', 'xhtml', 'svg', 'mht', 'mhtml'];
	private const ARCHIVE_EXT = ['zip', 'rar', '7z', 'ace', 'arj', 'cab', 'tar', 'gz', 'tgz', 'xz', 'bz2', 'lzh', 'z'];

	private const PHISHING_PHRASES = [
		// FR
		'vérifiez votre compte', 'verifiez votre compte', 'confirmer votre identité', 'confirmez votre identité',
		'votre compte sera suspendu', 'votre compte a été suspendu', 'compte bloqué', 'mot de passe expire',
		'votre mot de passe expire', 'mettre à jour vos informations', 'mise à jour de vos coordonnées bancaires',
		'facture impayée', 'paiement refusé', 'colis en attente', 'frais de livraison', 'remboursement en attente',
		'vous avez gagné', 'carte cadeau', 'cartes cadeaux', 'virement urgent', 'changement de rib', 'nouveau rib',
		'action requise', 'dernier avertissement', 'connexion inhabituelle', 'boîte de réception est pleine',
		'votre boite mail', 'quota de stockage', 'cliquez ici pour', 'dans les 24 heures', 'sous 48 heures',
		// EN
		'verify your account', 'confirm your identity', 'account will be suspended', 'account has been suspended',
		'unusual sign-in', 'password expires', 'update your payment', 'payment failed', 'invoice overdue',
		'you have won', 'gift card', 'wire transfer', 'urgent request', 'act now', 'within 24 hours', 'mailbox is full',
		'bitcoin', 'crypto wallet', 'kindly', 'dear customer', 'dear user',
	];

	private const BRAND_WORDS = [
		'paypal', 'microsoft', 'office 365', 'outlook', 'apple', 'amazon', 'netflix', 'docusign', 'dhl', 'ups', 'fedex',
		'chronopost', 'colissimo', 'la poste', 'ameli', 'impots', 'impôts', 'caf', 'urssaf', 'banque', 'crédit agricole',
		'credit agricole', 'société générale', 'bnp', 'lcl', 'boursorama', 'antai', 'support', 'service client',
		'sécurité', 'security', 'administrator', 'administrateur', 'helpdesk', 'it team', 'nextcloud',
	];

	/**
	 * @param list<Link> $links
	 */
	public function score(ParsedMessage $m, array $links, AuthResults $auth, UnsubscribeInfo $unsub, ScoringContext $ctx): ScoreResult {
		$r = new ScoreResult();
		$from = $m->from();
		$fromDomain = $from?->domain() ?? '';
		$fromReg = UrlTools::registrableDomain($fromDomain);
		$isInternalFrom = $fromDomain !== '' && UrlTools::hostMatches($fromDomain, $ctx->internalDomains);

		// --- Sender lists ------------------------------------------------------------------
		if ($from !== null && self::listMatches($from, $ctx->blockList)) {
			$r->add('blocklist', 50);
		}
		$allowListed = $from !== null && self::listMatches($from, $ctx->allowList)
			&& ($auth->dmarc === 'pass' || $auth->dkimPassFor($fromDomain) || !$auth->present);
		if ($allowListed) {
			$r->add('allowlist', -20);
		}

		// --- Provider verdicts ---------------------------------------------------------------
		$this->scoreProviderHeaders($m, $r);

		// --- Authentication ------------------------------------------------------------------
		if ($auth->present) {
			if ($auth->dmarc === 'fail') {
				$r->add('dmarc_fail', 4);
			}
			if ($auth->spf === 'fail') {
				$r->add('spf_fail', 2);
			} elseif ($auth->spf === 'softfail') {
				$r->add('spf_softfail', 1);
			}
			if ($auth->dkim !== null && $auth->dkim !== 'pass' && $auth->dkim !== 'none') {
				$r->add('dkim_fail', 1);
			}
		}
		if ($isInternalFrom && !$this->authenticated($auth, $fromDomain)) {
			$r->add('internal_spoof', 6, [$fromDomain]);
		}

		// --- Identity tricks -----------------------------------------------------------------
		if ($from !== null) {
			$this->scoreIdentity($m, $from, $fromReg, $isInternalFrom, $ctx, $r);
		}
		if ($m->rawHeader('message-id') === null) {
			$r->add('no_msgid', 1);
		}
		if ($m->rawHeader('date') === null) {
			$r->add('no_date', 1);
		}

		// --- Links -----------------------------------------------------------------------------
		$this->scoreLinks($links, $fromReg, $ctx, $r);

		// --- Attachments ------------------------------------------------------------------------
		$this->scoreAttachments($m, $r);
		foreach (MessageAnalyzer::files($m) as $file) {
			$v = $ctx->fileVerdicts[$file['sha256']] ?? null;
			if ($v === LinkVerdict::MALICIOUS) {
				$r->add('att_known_malware', 15, [$file['name']], true);
			} elseif ($v === LinkVerdict::SUSPICIOUS) {
				$r->add('att_suspicious', 5, [$file['name']]);
			}
		}

		// --- Content -------------------------------------------------------------------------------
		$this->scoreContent($m, $links, $r, $unsub);

		// --- Unsubscribed but still sending ---------------------------------------------------------
		if ($from !== null) {
			$keys = array_filter([$from->canonical(), $unsub->listId]);
			foreach ($keys as $key) {
				$since = $ctx->unsubscribed[strtolower($key)] ?? null;
				if ($since !== null && $ctx->now - $since > 2 * 86400) {
					$r->add('after_unsub', 4);
					break;
				}
			}
		}

		$r->finalize($ctx->suspectThreshold, $ctx->spamThreshold);
		return $r;
	}

	private function authenticated(AuthResults $auth, string $domain): bool {
		return $auth->dmarc === 'pass' || $auth->dkimPassFor($domain) || $auth->spf === 'pass';
	}

	private function scoreProviderHeaders(ParsedMessage $m, ScoreResult $r): void {
		$flag = strtolower(trim($m->rawHeader('x-spam-flag') ?? ''));
		$status = strtolower(trim($m->rawHeader('x-spam-status') ?? ''));
		if ($flag === 'yes' || str_starts_with($status, 'yes')) {
			$r->add('provider_spam', 5);
		}
		$score = null;
		foreach (['x-rspamd-score', 'x-spam-score', 'x-spamd-score'] as $h) {
			$v = $m->rawHeader($h);
			if ($v !== null && preg_match('/-?\d+(\.\d+)?/', $v, $mm)) {
				$score = (float)$mm[0];
				break;
			}
		}
		if ($score === null && preg_match('/score=(-?\d+(\.\d+)?)/', $status, $mm)) {
			$score = (float)$mm[1];
		}
		if ($score !== null && $score >= 3) {
			$r->add('provider_score', (int)min(6, floor($score / 2)), [sprintf('%.1f', $score)]);
		}
	}

	private function scoreIdentity(ParsedMessage $m, Address $from, string $fromReg, bool $isInternalFrom, ScoringContext $ctx, ScoreResult $r): void {
		$name = mb_strtolower($from->name);
		if ($name !== '' && preg_match('/[a-z0-9._%+\-]+@([a-z0-9.\-]+\.[a-z]{2,})/i', $name, $nm)) {
			if (UrlTools::registrableDomain(strtolower($nm[1])) !== $fromReg) {
				$r->add('name_address', 3, [$nm[0]]);
			}
		}
		if (!$isInternalFrom && $name !== '') {
			foreach ($ctx->internalDomains as $d) {
				if ($d !== '' && str_contains($name, strtolower($d))) {
					$r->add('name_internal_domain', 4);
					break;
				}
			}
			foreach ($ctx->internalNames as $colleague) {
				$colleague = mb_strtolower(trim($colleague));
				if (mb_strlen($colleague) >= 5 && $name === $colleague) {
					$r->add('name_colleague', 4, [$from->name]);
					break;
				}
			}
		}
		$isFreemail = in_array($from->domain(), self::FREEMAIL, true);
		if ($isFreemail && $name !== '') {
			foreach (self::BRAND_WORDS as $w) {
				if (preg_match('/\b' . preg_quote($w, '/') . '\b/u', $name)) {
					$r->add('brand_freemail', 2, [$from->name]);
					break;
				}
			}
		}
		$replyTo = $m->addresses('reply-to')[0] ?? null;
		if ($replyTo !== null && $replyTo->domain() !== '' && UrlTools::registrableDomain($replyTo->domain()) !== $fromReg) {
			if (in_array($replyTo->domain(), self::FREEMAIL, true) && !$isFreemail) {
				$r->add('replyto_freemail', 3, [$replyTo->email]);
			} elseif (!$m->rawHeader('list-id')) {
				$r->add('replyto_mismatch', 1, [$replyTo->email]);
			}
		}
	}

	/** @param list<Link> $links */
	private function scoreLinks(array $links, string $fromReg, ScoringContext $ctx, ScoreResult $r): void {
		$mismatch = $ip = $puny = $short = $tld = $cred = $form = $loginHttp = 0;
		$malicious = [];
		$suspicious = [];
		foreach ($links as $link) {
			$host = $link->host();
			if ($host === '') {
				continue;
			}
			$reg = UrlTools::registrableDomain($host);
			$internal = UrlTools::hostMatches($host, $ctx->internalDomains);

			$target = UrlTools::embeddedTarget($link->url);
			$verdict = LinkVerdict::worst(
				$ctx->urlVerdicts[$link->url] ?? LinkVerdict::CLEAN,
				$ctx->domainVerdicts[$reg] ?? LinkVerdict::CLEAN,
				$target !== null ? ($ctx->domainVerdicts[UrlTools::registrableDomain(UrlTools::host($target))] ?? LinkVerdict::CLEAN) : LinkVerdict::CLEAN,
			);
			if ($verdict === LinkVerdict::MALICIOUS) {
				$malicious[$host] = true;
			} elseif ($verdict === LinkVerdict::SUSPICIOUS) {
				$suspicious[$host] = true;
			}
			if ($internal) {
				continue;
			}
			if (($shown = $link->displayMismatch()) !== null && $mismatch < 2) {
				$mismatch++;
				$r->add('link_mismatch', 3, [$shown, $host]);
			}
			if (UrlTools::isIp($host) && $ip < 2) {
				$ip++;
				$r->add('link_ip', 2, [$host]);
			}
			if (UrlTools::isPunycode($host) && $puny < 1) {
				$puny++;
				$r->add('link_punycode', 2, [$host]);
			}
			if (UrlTools::hasCredentials($link->url) && $cred < 1) {
				$cred++;
				$r->add('link_userinfo', 3);
			}
			if (UrlTools::isShortener($host) && $short < 2) {
				$short++;
				$r->add('link_shortener', 1, [$host]);
			}
			if (in_array(UrlTools::tld($host), UrlTools::SUSPICIOUS_TLDS, true) && $tld < 3) {
				$tld++;
				$r->add('link_tld', 1, [UrlTools::tld($host)]);
			}
			if ($link->source === 'form' && $form < 1 && $reg !== $fromReg) {
				$form++;
				$r->add('html_form', 3, [$host]);
			}
			if (str_starts_with($link->url, 'http://') && $loginHttp < 1
				&& preg_match('#/(log-?in|sign-?in|verify|verif|account|compte|secure|update|password|webscr|banking)#i', $link->url)) {
				$loginHttp++;
				$r->add('http_login', 2);
			}
		}
		foreach (array_slice(array_keys($malicious), 0, 2) as $host) {
			$r->add('link_malicious', 12, [$host], true);
		}
		foreach (array_slice(array_keys($suspicious), 0, 2) as $host) {
			$r->add('link_suspicious', 4, [$host]);
		}
	}

	private function scoreAttachments(ParsedMessage $m, ScoreResult $r): void {
		foreach ($m->attachments() as $att) {
			$name = $att->filename() ?? '';
			if ($name === '') {
				continue;
			}
			if (preg_match('/[\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', $name)) {
				$r->add('att_rtlo', 12, [$name], true);
				continue;
			}
			$lower = mb_strtolower($name);
			$parts = explode('.', $lower);
			$ext = count($parts) > 1 ? end($parts) : '';
			$prev = count($parts) > 2 ? $parts[count($parts) - 2] : '';
			if (in_array($ext, self::EXECUTABLE_EXT, true)) {
				$r->add('att_exec', 12, [$name], true);
			} elseif (in_array($ext, self::DISK_IMAGE_EXT, true)) {
				$r->add('att_diskimage', 5, [$name]);
			} elseif (in_array($ext, self::MACRO_EXT, true)) {
				$r->add('att_macro', 4, [$name]);
			} elseif (in_array($ext, self::HTML_EXT, true)) {
				$r->add('att_html', 3, [$name]);
			} elseif (in_array($ext, self::ARCHIVE_EXT, true)) {
				$inner = $this->executableInsideZip($att->decodedBody(), $ext);
				if ($inner !== null) {
					$r->add('att_zip_exec', 12, [$name, $inner], true);
				} else {
					$r->add('att_archive', 1, [$name]);
				}
			}
			if ($prev !== '' && in_array($prev, ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png', 'txt'], true) && $ext !== $prev
				&& (in_array($ext, self::EXECUTABLE_EXT, true) || in_array($ext, self::HTML_EXT, true) || in_array($ext, self::ARCHIVE_EXT, true))) {
				$r->add('att_double_ext', 3, [$name]);
			}
		}
	}

	private function executableInsideZip(string $data, string $ext): ?string {
		if ($ext !== 'zip' || strlen($data) > 25 * 1024 * 1024 || !class_exists(\ZipArchive::class)) {
			return null;
		}
		$tmp = tempnam(sys_get_temp_dir(), 'mgzip');
		if ($tmp === false) {
			return null;
		}
		try {
			file_put_contents($tmp, $data);
			$zip = new \ZipArchive();
			if ($zip->open($tmp) !== true) {
				return null;
			}
			for ($i = 0; $i < min($zip->numFiles, 200); $i++) {
				$entry = (string)$zip->getNameIndex($i);
				$e = strtolower(pathinfo($entry, PATHINFO_EXTENSION));
				if (in_array($e, self::EXECUTABLE_EXT, true) || in_array($e, self::DISK_IMAGE_EXT, true)) {
					$zip->close();
					return basename($entry);
				}
			}
			$zip->close();
			return null;
		} finally {
			@unlink($tmp);
		}
	}

	/** @param list<Link> $links */
	private function scoreContent(ParsedMessage $m, array $links, ScoreResult $r, UnsubscribeInfo $unsub): void {
		$text = mb_strtolower($m->subject() . "\n" . mb_substr($m->plainText(), 0, 20000));
		$text = preg_replace('/\s+/u', ' ', $text) ?? $text;
		$hits = [];
		foreach (self::PHISHING_PHRASES as $phrase) {
			if (str_contains($text, $phrase)) {
				$hits[] = $phrase;
			}
		}
		if ($hits !== []) {
			// newsletters legitimately say "cliquez ici" / "dear customer": weigh less
			$points = min($unsub->isNewsletter() ? 2 : 4, count($hits));
			$r->add('phrases', $points, [implode(', ', array_slice($hits, 0, 3))]);
		}
		$subject = $m->subject();
		$letters = preg_replace('/[^\p{L}]/u', '', $subject) ?? '';
		if (mb_strlen($letters) >= 12 && mb_strtoupper($letters) === $letters) {
			$r->add('subject_caps', 1);
		}
		if (preg_match('/[!?]{3,}|[€$]{2,}/u', $subject)) {
			$r->add('subject_punct', 1);
		}
		if (preg_match('/^\s*(re|tr|fw|fwd)\s*:/i', $subject) && $m->rawHeader('in-reply-to') === null && $m->rawHeader('references') === null) {
			$r->add('fake_reply', 2);
		}
		$plain = trim(preg_replace('#https?://\S+#', '', $m->plainText()) ?? '');
		if (mb_strlen($plain) < 40 && ($links !== [] || $m->attachments() !== [])) {
			$r->add('empty_body', 1);
		}
	}

	/** @param list<string> $list */
	public static function listMatches(Address $from, array $list): bool {
		$email = $from->canonical();
		$domain = $from->domain();
		foreach ($list as $entry) {
			$entry = strtolower(trim($entry));
			if ($entry === '') {
				continue;
			}
			if (str_contains($entry, '@')) {
				if (Address::canonicalize($entry) === $email) {
					return true;
				}
				continue;
			}
			$entry = ltrim($entry, '*.@');
			if ($domain === $entry || str_ends_with($domain, '.' . $entry)) {
				return true;
			}
		}
		return false;
	}
}
