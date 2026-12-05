<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Analysis\SortRules;
use OCA\ZerkMailShield\Imap\ImapClient;
use OCA\ZerkMailShield\Imap\ImapException;
use PHPUnit\Framework\TestCase;

class HardeningTest extends TestCase {
	public function testQuotedStringsEscapeQuotesAndBackslashes(): void {
		$this->assertSame('"a\\"b\\\\c"', ImapClient::quote('a"b\\c'));
	}

	/** @dataProvider controlCharacters */
	public function testQuotedStringsRefuseLineBreaks(string $value): void {
		$this->expectException(ImapException::class);
		ImapClient::quote($value);
	}

	public static function controlCharacters(): array {
		return [
			'CRLF' => ["Team\r\nA1 DELETE INBOX"],
			'CR' => ["x@y>\rA1 LOGOUT"],
			'LF' => ["x\nA1 LOGOUT"],
			'NUL' => ["x\0y"],
		];
	}

	public function testRuleFoldersLoseControlCharacters(): void {
		$rules = SortRules::sanitize([['field' => 'from', 'contains' => '@x.org', 'folder' => "Partners/X\r\nA1 DELETE INBOX"]]);
		$this->assertSame('Partners/XA1 DELETE INBOX', $rules[0]['folder']);
	}
}
