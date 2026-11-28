<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCP\IL10N;

/**
 * Human readable texts for the reasons stored with each verdict. Reasons are stored as
 * code + parameters so they can be shown in the reader's language.
 */
final class ReasonCatalog {
	/** Source texts; keep them in sync with l10n/ (checked by the unit tests). */
	public const TEXTS = [
		'blocklist' => 'Sender is on the block list',
		'allowlist' => 'Trusted sender (allow list)',
		'dmarc_fail' => 'DMARC failed: the sender is not authorised for this domain',
		'spf_fail' => 'SPF failed: the sending server is not authorised',
		'spf_softfail' => 'Doubtful SPF result (softfail)',
		'dkim_fail' => 'Invalid DKIM signature',
		'internal_spoof' => 'Claims to be %1$s without being authenticated',
		'no_msgid' => 'No Message-ID',
		'no_date' => 'No date',
		'att_known_malware' => 'Attachment identified as malware: %1$s',
		'att_suspicious' => 'Attachment flagged as suspicious: %1$s',
		'after_unsub' => 'Still sending more than 48 hours after unsubscribing',
		'provider_spam' => 'Marked as spam by the mail provider',
		'provider_score' => 'High spam score from the mail provider (%1$s)',
		'name_address' => 'The display name contains another address (%1$s)',
		'name_internal_domain' => 'Display name imitating our domain from an outside address',
		'name_colleague' => 'Impersonates %1$s from an outside address',
		'brand_freemail' => '"%1$s" writing from a free webmail address',
		'replyto_freemail' => 'Replies would go to a free webmail address (%1$s)',
		'replyto_mismatch' => 'Different reply-to address (%1$s)',
		'link_mismatch' => 'Link shows "%1$s" but leads to %2$s',
		'link_ip' => 'Link to a bare IP address (%1$s)',
		'link_punycode' => 'Internationalised domain that may imitate another one (%1$s)',
		'link_userinfo' => 'Link using "@" to hide its real destination',
		'link_shortener' => 'Shortened link hiding its destination (%1$s)',
		'link_tld' => 'Domain extension often used for abuse (.%1$s)',
		'html_form' => 'Embedded form sending data to %1$s',
		'http_login' => 'Unencrypted login page (http)',
		'link_malicious' => 'Link reported as malicious by antivirus engines (%1$s)',
		'link_suspicious' => 'Link flagged as suspicious by antivirus engines (%1$s)',
		'att_rtlo' => 'Disguised attachment name (right-to-left override): %1$s',
		'att_exec' => 'Executable attachment: %1$s',
		'att_diskimage' => 'Disk image attachment: %1$s',
		'att_macro' => 'Office document with macros: %1$s',
		'att_html' => 'Web page attachment (often a fake form): %1$s',
		'att_zip_exec' => 'Archive %1$s contains an executable (%2$s)',
		'att_archive' => 'Archive attachment: %1$s',
		'att_double_ext' => 'Misleading double extension: %1$s',
		'phrases' => 'Typical phishing wording: %1$s',
		'subject_caps' => 'Subject written in capital letters',
		'subject_punct' => 'Excessive punctuation in the subject',
		'fake_reply' => 'Looks like a reply but belongs to no existing conversation',
		'empty_body' => 'Almost empty message with only a link or an attachment',
		'manual_release' => 'Released manually by %1$s',
		'manual_quarantine' => 'Quarantined manually by %1$s',
	];

	/** @param array{code?: string, params?: list<string>, label?: string} $reason */
	public static function render(array $reason, IL10N $l): string {
		$code = (string)($reason['code'] ?? '');
		$label = (string)($reason['label'] ?? $code);
		// Rows written before reasons had parameters only carry a ready-made label
		if (!isset(self::TEXTS[$code]) || (!isset($reason['params']) && isset($reason['label']))) {
			return $label;
		}
		try {
			return (string)$l->t(self::TEXTS[$code], array_map('strval', (array)$reason['params']));
		} catch (\ValueError) {
			return $label;
		}
	}

	/**
	 * @param list<array> $reasons
	 * @return list<array{code: string, points: int, label: string}>
	 */
	public static function renderAll(array $reasons, IL10N $l): array {
		$out = [];
		foreach ($reasons as $r) {
			$out[] = ['code' => (string)($r['code'] ?? ''), 'points' => (int)($r['points'] ?? 0), 'label' => self::render($r, $l)];
		}
		return $out;
	}
}
