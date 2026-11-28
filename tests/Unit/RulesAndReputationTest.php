<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Analysis\MessageAnalyzer;
use OCA\ZerkMailShield\Analysis\ScoringContext;
use OCA\ZerkMailShield\Analysis\SortRules;
use OCA\ZerkMailShield\Analysis\SpamScorer;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Http\HttpResult;
use OCA\ZerkMailShield\Mail\MimeParser;
use OCA\ZerkMailShield\Scan\UrlhausClient;
use PHPUnit\Framework\TestCase;

class RulesAndReputationTest extends TestCase {
	public function testSortRules(): void {
		$rules = SortRules::fromJson(json_encode([
			['field' => 'from', 'contains' => '@ovh.com', 'folder' => 'Partenaires/OVH'],
			['field' => 'subject', 'contains' => 'Facture', 'folder' => 'Trésorerie'],
			['field' => 'from', 'contains' => '', 'folder' => 'Ignorée'],
			['field' => 'to', 'contains' => 'x', 'folder' => 'INBOX'],
		]));
		$this->assertCount(2, $rules->all(), 'empty pattern and INBOX target are dropped');
		$msg = fn (array $h) => MimeParser::parse(MessageFactory::simple($h));
		$this->assertSame('Partenaires/OVH', $rules->match($msg(['From' => 'OVHcloud <noreply@mail.ovh.com>', 'Subject' => 'Votre facture'])));
		$this->assertSame('Trésorerie', $rules->match($msg(['From' => 'compta@fournisseur.fr', 'Subject' => 'Votre FACTURE n°12'])));
		// look-alike domain must not match the @ovh.com rule
		$this->assertNull($rules->match($msg(['From' => 'noreply@ovh.com.evil.tld', 'Subject' => 'Bonjour'])));
		$this->assertNull($rules->match($msg(['From' => 'a@b.fr', 'Subject' => 'Réunion'])));
	}

	public function testKnownMalwareAttachmentIsDangerous(): void {
		$payload = str_repeat('%PDF-1.7 fake invoice ', 40);
		$raw = MessageFactory::multipart(['From' => 'compta@fournisseur.fr', 'To' => 'compta@societe.fr', 'Subject' => 'Facture',
			'Authentication-Results' => 'mx; spf=pass; dkim=pass header.d=fournisseur.fr; dmarc=pass'], [
			['type' => 'text/plain; charset=utf-8', 'body' => 'Bonjour, veuillez trouver la facture du mois en pièce jointe. Cordialement.'],
			['type' => 'application/pdf', 'body' => $payload, 'filename' => 'facture.pdf', 'encoding' => 'base64'],
			['type' => 'image/png', 'body' => str_repeat('x', 600), 'filename' => 'logo.png', 'encoding' => 'base64'],
		]);
		$a = (new MessageAnalyzer([], '', [], []))->analyze($raw);
		$this->assertCount(1, $a->files, 'images are not looked up');
		$this->assertSame(hash('sha256', $payload), $a->files[0]['sha256']);
		$ctx = new ScoringContext(suspectThreshold: 5, spamThreshold: 10, now: time(), fileVerdicts: [$a->files[0]['sha256'] => LinkVerdict::MALICIOUS]);
		$r = (new SpamScorer())->score($a->message, $a->links, $a->auth, $a->unsubscribe, $ctx);
		$this->assertSame(Verdict::DANGEROUS, $r->verdict);
		$this->assertContains('att_known_malware', array_column($r->reasons, 'code'));
	}

	public function testUrlhausClient(): void {
		$http = new FakeHttp();
		$http->responses = [
			new HttpResult(200, '{"query_status":"ok","url_status":"online","threat":"malware_download","urlhaus_reference":"https://urlhaus.abuse.ch/url/1/"}'),
			new HttpResult(200, '{"query_status":"no_results"}'),
			new HttpResult(200, '{"query_status":"ok","url_count":"3","urls":[{"url_status":"offline"},{"url_status":"offline"}]}'),
			new HttpResult(200, '{"query_status":"ok","signature":"AgentTesla"}'),
			new HttpResult(403, '{"query_status":"unknown_auth_key"}'),
		];
		$uh = new UrlhausClient($http, 'key');
		$this->assertSame(LinkVerdict::MALICIOUS, $uh->lookupUrl('http://bad.example/x.exe')->verdict);
		$this->assertSame(['url' => 'http://bad.example/x.exe'], $http->calls[0]['body']);
		$this->assertSame('key', $http->calls[0]['headers']['Auth-Key']);
		$this->assertSame('https://urlhaus-api.abuse.ch/v1/url/', $http->calls[0]['url']);
		$this->assertSame(LinkVerdict::UNKNOWN, $uh->lookupUrl('https://fine.example/')->verdict);
		$this->assertSame(LinkVerdict::SUSPICIOUS, $uh->lookupHost('old-bad.example')->verdict);
		$file = $uh->lookupPayload(str_repeat('a', 64));
		$this->assertSame(LinkVerdict::MALICIOUS, $file->verdict);
		$this->assertStringContainsString('AgentTesla', $file->detail);
		$this->expectException(\OCA\ZerkMailShield\Scan\ScannerException::class);
		$uh->lookupHost('x.example');
	}
}
