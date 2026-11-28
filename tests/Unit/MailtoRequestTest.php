<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Analysis\MailtoRequest;
use PHPUnit\Framework\TestCase;

class MailtoRequestTest extends TestCase {
	private const SIGNED = ['dmarc' => 'pass', 'dkimDomains' => ['news.boutique.com']];

	public function testLegitimateRequestKeepsAddressAndKeyword(): void {
		$r = MailtoRequest::fromUri('mailto:unsub-4471@boutique.com?subject=unsubscribe%20list-4471', 'news@boutique.com', self::SIGNED);
		$this->assertSame('unsub-4471@boutique.com', $r->to);
		$this->assertSame('unsubscribe list-4471', $r->subject);
	}

	public function testEspDomainSignedWithDkimIsAccepted(): void {
		$r = MailtoRequest::fromUri('mailto:u-abc@list.mcsv.net', 'news@client.org', ['dmarc' => 'pass', 'dkimDomains' => ['client.org', 'mcsv.net']]);
		$this->assertSame('u-abc@list.mcsv.net', $r->to);
		$this->assertSame('unsubscribe', $r->subject);
	}

	public function testThirdPartyRecipientIsRefused(): void {
		$this->expectException(\InvalidArgumentException::class);
		MailtoRequest::fromUri('mailto:victim@other-company.com?subject=unsubscribe', 'news@boutique.com', self::SIGNED);
	}

	public function testSpoofedFromDomainIsNotTrustedWithoutDmarc(): void {
		$this->expectException(\InvalidArgumentException::class);
		MailtoRequest::fromUri('mailto:ceo@bank.example', 'ceo@bank.example', ['dmarc' => 'fail', 'dkimDomains' => []]);
	}

	public function testAttackerTextIsNeverSent(): void {
		$uri = 'mailto:unsub@boutique.com?subject=' . rawurlencode("Urgent: wire 9,800 EUR today\r\nBcc: x@evil.example")
			. '&body=' . rawurlencode('Please pay the attached invoice');
		$r = MailtoRequest::fromUri($uri, 'news@boutique.com', self::SIGNED);
		$this->assertSame('unsubscribe', $r->subject);
		$this->assertSame('unsubscribe', MailtoRequest::BODY);
	}

	public function testOnlyTheMailtoAddressIsUsed(): void {
		$r = MailtoRequest::fromUri('mailto:unsub@boutique.com?to=victim@other.example&cc=victim2@other.example', 'news@boutique.com', self::SIGNED);
		$this->assertSame('unsub@boutique.com', $r->to);
	}

	public function testSeveralAddressesAreRefused(): void {
		$this->expectException(\InvalidArgumentException::class);
		MailtoRequest::fromUri('mailto:unsub@boutique.com,victim@other.example', 'news@boutique.com', self::SIGNED);
	}
}
