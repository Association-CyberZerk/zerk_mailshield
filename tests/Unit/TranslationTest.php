<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Analysis\ReasonCatalog;
use PHPUnit\Framework\TestCase;

class TranslationTest extends TestCase {
	private const PLACEHOLDER = '/%(\d\$)?[sd]|%n|\{\w+\}/';

	public function testEveryScoringReasonHasAText(): void {
		$code = file_get_contents(__DIR__ . '/../../lib/Analysis/SpamScorer.php');
		preg_match_all("/->add\\('([a-z_]+)'/", $code, $m);
		$this->assertNotEmpty($m[1]);
		foreach (array_unique($m[1]) as $reason) {
			$this->assertArrayHasKey($reason, ReasonCatalog::TEXTS, "No text for reason $reason");
		}
	}

	public function testTranslationsAreComplete(): void {
		$script = __DIR__ . '/../../scripts/l10n.php';
		exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' check 2>&1', $output, $exit);
		$this->assertSame(0, $exit, implode("\n", $output));
	}

	public function testPlaceholdersAreKept(): void {
		$fr = json_decode(file_get_contents(__DIR__ . '/../../l10n/fr.json'), true)['translations'];
		foreach ($fr as $source => $translation) {
			$english = str_contains($source, '::') ? explode('::', $source)[1] : $source;
			preg_match_all(self::PLACEHOLDER, $english, $expected);
			foreach ((array)$translation as $text) {
				preg_match_all(self::PLACEHOLDER, $text, $actual);
				$this->assertEqualsCanonicalizing(array_unique($expected[0]), array_unique($actual[0]), "Placeholders differ in: $source");
			}
		}
	}
}
