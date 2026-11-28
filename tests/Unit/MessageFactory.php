<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

/**
 * Builds raw RFC 5322 messages for tests.
 */
final class MessageFactory {
	public static function simple(array $headers, string $body = 'Bonjour, ceci est un message de test assez long pour ne pas être vide.', string $contentType = 'text/plain; charset=utf-8'): string {
		$defaults = [
			'Message-ID' => '<' . bin2hex(random_bytes(6)) . '@test.local>',
			'Date' => 'Fri, 27 Nov 2026 10:00:00 +0100',
			'MIME-Version' => '1.0',
			'Content-Type' => $contentType,
		];
		$all = array_merge($defaults, $headers);
		$out = '';
		foreach ($all as $name => $value) {
			foreach ((array)$value as $v) {
				if ($v === null) {
					continue;
				}
				$out .= $name . ': ' . $v . "\r\n";
			}
		}
		return $out . "\r\n" . $body;
	}

	/**
	 * @param list<array{type: string, body: string, filename?: string, encoding?: string}> $parts
	 */
	public static function multipart(array $headers, array $parts, string $subtype = 'mixed'): string {
		$boundary = 'b' . bin2hex(random_bytes(8));
		$body = "This is a multi-part message.\r\n";
		foreach ($parts as $p) {
			$body .= "--$boundary\r\nContent-Type: {$p['type']}\r\n";
			$enc = $p['encoding'] ?? '8bit';
			$body .= "Content-Transfer-Encoding: $enc\r\n";
			if (isset($p['filename'])) {
				$body .= "Content-Disposition: attachment; filename=\"{$p['filename']}\"\r\n";
			}
			$content = $p['body'];
			if ($enc === 'base64') {
				$content = chunk_split(base64_encode($content), 76, "\r\n");
			} elseif ($enc === 'quoted-printable') {
				$content = quoted_printable_encode($content);
			}
			$body .= "\r\n" . $content . "\r\n";
		}
		$body .= "--$boundary--\r\n";
		return self::simple($headers, $body, "multipart/$subtype; boundary=\"$boundary\"");
	}
}
