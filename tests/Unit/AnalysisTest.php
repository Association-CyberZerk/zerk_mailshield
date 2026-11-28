<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Analysis\AuthResults;
use OCA\ZerkMailShield\Analysis\DmarcReport;
use OCA\ZerkMailShield\Analysis\LinkVerdict;
use OCA\ZerkMailShield\Analysis\MessageAnalyzer;
use OCA\ZerkMailShield\Analysis\RecipientResolver;
use OCA\ZerkMailShield\Analysis\ScoringContext;
use OCA\ZerkMailShield\Analysis\SpamScorer;
use OCA\ZerkMailShield\Analysis\UnsubscribeInfo;
use OCA\ZerkMailShield\Analysis\Verdict;
use OCA\ZerkMailShield\Mail\MimeParser;
use OCA\ZerkMailShield\Mail\UrlExtractor;
use OCA\ZerkMailShield\Mail\UrlTools;
use PHPUnit\Framework\TestCase;

class AnalysisTest extends TestCase {
	private const ALIASES = ['contact@societe.fr', 'alice@societe.fr', 'bob@societe.fr', 'compta@societe.fr'];

	private function analyzer(): MessageAnalyzer {
		return new MessageAnalyzer(self::ALIASES, 'contact@societe.fr', ['societe.fr'], MessageAnalyzer::DEFAULT_TRUSTED_LINK_DOMAINS);
	}

	private function ctx(array $urlVerdicts = [], array $domainVerdicts = []): ScoringContext {
		return new ScoringContext(['societe.fr'], ['Alice Martin', 'Bob Durand'], ['partenaire.fr'], ['spammeur.biz'], [], $urlVerdicts, $domainVerdicts, 5, 10, time());
	}

	private function score(string $raw, ?ScoringContext $ctx = null) {
		$a = $this->analyzer()->analyze($raw);
		return (new SpamScorer())->score($a->message, $a->links, $a->auth, $a->unsubscribe, $ctx ?? $this->ctx());
	}

	// --- Recipients ---------------------------------------------------------------------------

	public function testRecipientFromToHeaderIgnoresMainDeliveredTo(): void {
		$raw = MessageFactory::simple(['Delivered-To' => 'contact@societe.fr', 'To' => 'Alice <Alice+devis@Societe.fr>', 'From' => 'client@client.com']);
		$this->assertSame(['alice@societe.fr'], (new RecipientResolver(self::ALIASES, 'contact@societe.fr'))->resolve(MimeParser::parse($raw)));
	}

	public function testEnvelopeAliasWinsOverVisibleRecipients(): void {
		// Provider delivered one copy per alias: this copy is Bob's only
		$raw = MessageFactory::simple(['X-Original-To' => 'bob@societe.fr', 'To' => 'alice@societe.fr', 'Cc' => 'bob@societe.fr', 'From' => 'x@client.com']);
		$this->assertSame(['bob@societe.fr'], (new RecipientResolver(self::ALIASES, 'contact@societe.fr'))->resolve(MimeParser::parse($raw)));
	}

	public function testMultipleVisibleRecipientsAndBccViaReceived(): void {
		$raw = MessageFactory::simple([
			'Received' => ['from mx (mx [1.2.3.4]) by mx.example.net with ESMTPS id abc for <compta@societe.fr>; Fri, 27 Nov 2026 10:00:00 +0000'],
			'To' => 'alice@societe.fr, partenaire@ailleurs.com', 'Cc' => 'contact@societe.fr', 'From' => 'x@client.com',
		]);
		$this->assertSame(['alice@societe.fr', 'compta@societe.fr', 'contact@societe.fr'], (new RecipientResolver(self::ALIASES, 'contact@societe.fr'))->resolve(MimeParser::parse($raw)));
	}

	public function testMainAddressOnlyWhenNothingElse(): void {
		$raw = MessageFactory::simple(['Delivered-To' => 'contact@societe.fr', 'To' => 'undisclosed-recipients:;', 'From' => 'x@client.com']);
		$this->assertSame(['contact@societe.fr'], (new RecipientResolver(self::ALIASES, 'contact@societe.fr'))->resolve(MimeParser::parse($raw)));
	}

	// --- Unsubscribe ------------------------------------------------------------------------------

	public function testOneClickUnsubscribeRequiresSignedHeaders(): void {
		$headers = [
			'From' => 'News <news@boutique.com>', 'To' => 'alice@societe.fr', 'Subject' => 'Nos promos',
			'List-Unsubscribe' => '<mailto:unsub@boutique.com?subject=stop>, <https://boutique.com/u/abc123>',
			'List-Unsubscribe-Post' => 'List-Unsubscribe=One-Click',
			'Authentication-Results' => 'mx.example.net; dkim=pass header.d=boutique.com header.s=s1; spf=pass smtp.mailfrom=boutique.com; dmarc=pass header.from=boutique.com',
			'DKIM-Signature' => 'v=1; a=rsa-sha256; d=boutique.com; s=s1; h=from:to:subject:list-unsubscribe:list-unsubscribe-post; bh=x; b=y',
		];
		$a = $this->analyzer()->analyze(MessageFactory::simple($headers));
		$this->assertTrue($a->unsubscribe->isNewsletter());
		$this->assertSame(UnsubscribeInfo::METHOD_ONE_CLICK, $a->unsubscribe->bestMethod());
		$this->assertSame('https://boutique.com/u/abc123', $a->unsubscribe->oneClickUrl());

		// Same message but the signature does not cover List-Unsubscribe-Post: fall back to mailto
		$headers['DKIM-Signature'] = 'v=1; d=boutique.com; s=s1; h=from:to:subject; bh=x; b=y';
		$b = $this->analyzer()->analyze(MessageFactory::simple($headers));
		$this->assertSame(UnsubscribeInfo::METHOD_MAILTO, $b->unsubscribe->bestMethod());
	}

	public function testBodyUnsubscribeLinkDetected(): void {
		$html = '<html><body><p>Promo !</p><p>Pour ne plus recevoir nos emails, <a href="https://news.boutique.com/optout?id=42">cliquez ici</a>.</p><a href="https://boutique.com/produit">Voir</a></body></html>';
		$raw = MessageFactory::simple(['From' => 'news@boutique.com', 'To' => 'bob@societe.fr', 'Precedence' => 'bulk'], $html, 'text/html; charset=utf-8');
		$a = $this->analyzer()->analyze($raw);
		$this->assertSame(['https://news.boutique.com/optout?id=42'], $a->unsubscribe->bodyLinks);
		$this->assertSame(UnsubscribeInfo::METHOD_LINK, $a->unsubscribe->bestMethod());
		// the private unsubscribe link must never be selected for third-party scanning
		$this->assertNotContains('https://news.boutique.com/optout?id=42', $a->scanUrls);
		$this->assertContains('https://boutique.com/produit', $a->scanUrls);
	}

	// --- Scoring -------------------------------------------------------------------------------------

	public function testLegitimateMailIsClean(): void {
		$raw = MessageFactory::simple([
			'From' => 'Client <jean@client.com>', 'To' => 'alice@societe.fr', 'Subject' => 'Devis pour le projet',
			'Authentication-Results' => 'mx.example.net; spf=pass smtp.mailfrom=client.com; dkim=pass header.d=client.com; dmarc=pass',
		], "Bonjour Alice,\n\nPouvez-vous m'envoyer le devis ? Le cahier des charges est ici : https://client.com/docs/cdc.pdf\n\nMerci");
		$r = $this->score($raw);
		$this->assertSame(Verdict::CLEAN, $r->verdict, json_encode($r->reasons));
	}

	public function testPhishingIsSpam(): void {
		$html = '<p>Cher client, votre compte sera suspendu. Vérifiez votre compte dans les 24 heures :</p>'
			. '<a href="http://192.168.13.37/paypal/login.php">https://www.paypal.com/signin</a>';
		$raw = MessageFactory::simple([
			'From' => '"Service Client PayPal" <securite.paypal2026@gmail.com>', 'To' => 'compta@societe.fr',
			'Subject' => 'ACTION REQUISE SUR VOTRE COMPTE',
			'Reply-To' => 'helpdesk@paypa1-support.top',
			'Authentication-Results' => 'mx.example.net; spf=softfail smtp.mailfrom=gmail.com; dkim=none; dmarc=fail header.from=gmail.com',
		], $html, 'text/html; charset=utf-8');
		$r = $this->score($raw);
		$codes = array_column($r->reasons, 'code');
		$this->assertContains('link_mismatch', $codes);
		$this->assertContains('link_ip', $codes);
		$this->assertContains('brand_freemail', $codes);
		$this->assertContains('dmarc_fail', $codes);
		$this->assertSame(Verdict::SPAM, $r->verdict, json_encode($r->reasons, JSON_UNESCAPED_UNICODE));
	}

	public function testInternalSpoofAndCeoFraud(): void {
		$raw = MessageFactory::simple([
			'From' => 'Alice Martin <alice@societe.fr>', 'To' => 'compta@societe.fr', 'Subject' => 'Virement urgent',
			'Reply-To' => 'alice.martin.dg@outlook.com',
			'Authentication-Results' => 'mx.example.net; spf=fail smtp.mailfrom=societe.fr; dkim=none; dmarc=fail header.from=societe.fr',
		], 'Peux-tu faire un virement urgent aujourd\'hui ? Je suis en réunion, réponds uniquement par mail.');
		$r = $this->score($raw);
		$codes = array_column($r->reasons, 'code');
		$this->assertContains('internal_spoof', $codes);
		$this->assertContains('replyto_freemail', $codes);
		$this->assertSame(Verdict::SPAM, $r->verdict);
	}

	public function testMaliciousLinkVerdictIsDangerous(): void {
		$raw = MessageFactory::simple(['From' => 'jean@client.com', 'To' => 'bob@societe.fr', 'Subject' => 'Document',
			'Authentication-Results' => 'mx; spf=pass; dkim=pass header.d=client.com; dmarc=pass'],
			'Voici le document partagé : https://files-share.example.net/d/8812 bonne journée à toi et à toute l\'équipe');
		$r = $this->score($raw, $this->ctx(['https://files-share.example.net/d/8812' => LinkVerdict::MALICIOUS]));
		$this->assertSame(Verdict::DANGEROUS, $r->verdict);
		// allow-listing a sender never hides a malicious link
		$r2 = $this->score(str_replace('jean@client.com', 'jean@partenaire.fr', $raw), $this->ctx([], ['example.net' => LinkVerdict::MALICIOUS]));
		$this->assertSame(Verdict::DANGEROUS, $r2->verdict);
	}

	public function testExecutableInZipIsDangerous(): void {
		$tmp = tempnam(sys_get_temp_dir(), 'z');
		$zip = new \ZipArchive();
		$zip->open($tmp, \ZipArchive::OVERWRITE);
		$zip->addFromString('Facture_2026.pdf.exe', 'MZ fake');
		$zip->close();
		$data = file_get_contents($tmp);
		unlink($tmp);
		$raw = MessageFactory::multipart(['From' => 'compta@fournisseur.com', 'To' => 'compta@societe.fr', 'Subject' => 'Facture'], [
			['type' => 'text/plain; charset=utf-8', 'body' => 'Veuillez trouver la facture ci-jointe, cordialement, le service comptable.'],
			['type' => 'application/zip', 'body' => $data, 'filename' => 'facture.zip', 'encoding' => 'base64'],
		]);
		$r = $this->score($raw);
		$this->assertContains('att_zip_exec', array_column($r->reasons, 'code'));
		$this->assertSame(Verdict::DANGEROUS, $r->verdict);
	}

	public function testBlocklistAndAllowlist(): void {
		$raw = MessageFactory::simple(['From' => 'promo@mail.spammeur.biz', 'To' => 'alice@societe.fr', 'Subject' => 'Salut']);
		$this->assertSame(Verdict::SPAM, $this->score($raw)->verdict);
		$raw2 = MessageFactory::simple(['From' => 'Paul <paul@partenaire.fr>', 'To' => 'alice@societe.fr', 'Subject' => 'RE: devis',
			'Authentication-Results' => 'mx; spf=pass; dkim=pass header.d=partenaire.fr; dmarc=pass']);
		$r2 = $this->score($raw2);
		$this->assertContains('allowlist', array_column($r2->reasons, 'code'));
		$this->assertSame(Verdict::CLEAN, $r2->verdict);
	}

	// --- Links -------------------------------------------------------------------------------------------

	public function testScanTargetsSkipInternalAndTrustedAndPrioritiseSuspicious(): void {
		$html = '';
		for ($i = 0; $i < 20; $i++) {
			$html .= "<a href=\"https://track.newsletter.com/c/$i\">article $i</a>";
		}
		$html .= '<a href="https://www.societe.fr/x">nous</a><a href="https://www.google.com/maps">carte</a>'
			. '<a href="https://bit.ly/3abc">https://ma-banque.fr</a>';
		$a = $this->analyzer()->analyze(MessageFactory::simple(['From' => 'n@newsletter.com', 'To' => 'bob@societe.fr'], $html, 'text/html'));
		$this->assertSame('https://bit.ly/3abc', $a->scanUrls[0]);
		$this->assertCount(8, $a->scanUrls);
		$this->assertContains('newsletter.com', $a->scanDomains);
		$this->assertNotContains('societe.fr', $a->scanDomains);
		$this->assertNotContains('google.com', $a->scanDomains);
	}

	public function testTrackingLinksDoNotBurnQuota(): void {
		$html = '';
		foreach (['ui.awin.com', 'www.facebook.com', 'twitter.com', 'www.awin.com'] as $i => $dest) {
			$html .= '<a href="https://lvbrh8tp.r.eu-west-1.awstrack.me/L0/https:%2F%2F' . $dest . '%2F/1/010201a20d0c1bc7-fa3b2b85-b68e-4a9b-8be4-8d90dcf1da15-000000/MA1Xjao49phNTNakG1fFgFRbMEs=47' . $i . '">lien ' . $i . '</a>';
		}
		$a = $this->analyzer()->analyze(MessageFactory::simple(['From' => 'no-reply@awin.com', 'To' => 'contact@societe.fr'], $html, 'text/html'));
		$this->assertSame([], $a->scanUrls);
		$this->assertSame(['awin.com'], $a->scanDomains, 'the shared tracker domain is replaced by the real destination');
		$this->assertSame('https://site.fr/', UrlTools::embeddedTarget('https://t.example/r?url=https%3A%2F%2Fsite.fr%2Fpage'));
		$this->assertNull(UrlTools::embeddedTarget('https://site.fr/blog/article'));
	}

	public function testTrackingPixelsDetected(): void {
		$html = '<p>Bonjour</p><img src="https://lvbrh8tp.r.eu-west-1.awstrack.me/I0/0102abc/xyz" width="1" height="1" alt="">'
			. '<img src="https://img.boutique.com/logo.png" width="200" height="60">'
			. '<img src="https://boutique.us1.list-manage.com/track/open.php?u=1&id=2">'
			. '<img src="https://t.mail.fr/p.gif" style="display: none">'
			. '<img src="cid:logo123" width="1" height="1">';
		$a = $this->analyzer()->analyze(MessageFactory::simple(['From' => 'news@boutique.com', 'To' => 'bob@societe.fr'], $html, 'text/html'));
		$this->assertSame(['lvbrh8tp.r.eu-west-1.awstrack.me', 'boutique.us1.list-manage.com', 't.mail.fr'], array_column($a->trackers, 'host'));
		$plain = $this->analyzer()->analyze(MessageFactory::simple(['From' => 'a@b.fr', 'To' => 'bob@societe.fr'], '<p>Rien</p><img src="https://site.fr/photo.jpg">', 'text/html'));
		$this->assertSame([], $plain->trackers);
	}

	public function testUrlTools(): void {
		$this->assertSame('https://exemple.fr/a?b=1', UrlTools::normalize('HTTPS://Exemple.FR/a?b=1#frag'));
		$this->assertSame('http://www.site.fr/', UrlTools::normalize('www.site.fr.'));
		$this->assertNull(UrlTools::normalize('mailto:a@b.fr'));
		$this->assertSame('bbc.co.uk', UrlTools::registrableDomain('news.bbc.co.uk'));
		$this->assertTrue(UrlTools::hasSensitiveQuery('https://x.com/reset?token=abc'));
		$this->assertFalse(UrlTools::hasSensitiveQuery('https://x.com/blog?page=2'));
		$this->assertTrue(UrlTools::isPunycode('xn--pypal-4ve.com'));
		$links = UrlExtractor::fromText('Voir https://exemple.fr/doc). Et www.autre.fr, merci.');
		$this->assertSame(['https://exemple.fr/doc', 'http://www.autre.fr/'], array_map(fn ($l) => $l->url, $links));
	}

	// --- Authentication ------------------------------------------------------------------------------------

	public function testAuthResultsTopMostHeaderOnly(): void {
		$raw = MessageFactory::simple([
			'Authentication-Results' => [
				'mx.example.net; dkim=pass (2048-bit key) header.d=boutique.com header.i=@boutique.com; spf=pass smtp.mailfrom=boutique.com; dmarc=pass (p=REJECT) header.from=boutique.com',
				'forged.example; dmarc=fail',
			],
			'From' => 'a@boutique.com',
		]);
		$auth = AuthResults::fromMessage(MimeParser::parse($raw));
		$this->assertSame('pass', $auth->dmarc);
		$this->assertTrue($auth->dkimPassFor('boutique.com'));
		$this->assertTrue($auth->dkimPassFor('mail.boutique.com'));
		$this->assertFalse($auth->dkimPassFor('autre.com'));
	}

	// --- DMARC -------------------------------------------------------------------------------------------------

	public function testDmarcAggregateGzipParsed(): void {
		$xml = <<<XML
<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata><org_name>google.com</org_name><email>noreply-dmarc-support@google.com</email><report_id>1234567890</report_id><date_range><begin>1764201600</begin><end>1764287999</end></date_range></report_metadata>
  <policy_published><domain>societe.fr</domain><p>quarantine</p></policy_published>
  <record><row><source_ip>203.0.113.5</source_ip><count>12</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>societe.fr</header_from></identifiers></record>
  <record><row><source_ip>198.51.100.66</source_ip><count>3</count><policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>societe.fr</header_from></identifiers></record>
</feedback>
XML;
		$raw = MessageFactory::multipart([
			'From' => 'noreply-dmarc-support@google.com', 'To' => 'dmarc@societe.fr',
			'Subject' => 'Report domain: societe.fr Submitter: google.com Report-ID: 1234567890',
		], [
			['type' => 'text/plain', 'body' => 'This is an aggregate report from google.com.'],
			['type' => 'application/gzip', 'body' => gzencode($xml), 'filename' => 'google.com!societe.fr!1764201600!1764287999.xml.gz', 'encoding' => 'base64'],
		]);
		$a = $this->analyzer()->analyze($raw);
		$this->assertNotNull($a->dmarc);
		$this->assertSame(DmarcReport::KIND_AGGREGATE, $a->dmarc->kind);
		$this->assertSame('google.com', $a->dmarc->orgName);
		$this->assertSame('societe.fr', $a->dmarc->domain);
		$this->assertSame(15, $a->dmarc->totalMessages());
		$this->assertSame(12, $a->dmarc->passingMessages());
		$this->assertSame([['ip' => '198.51.100.66', 'count' => 3]], $a->dmarc->failingSources());
	}

	public function testDmarcZipFromMicrosoftAndNonReport(): void {
		$tmp = tempnam(sys_get_temp_dir(), 'z');
		$zip = new \ZipArchive();
		$zip->open($tmp, \ZipArchive::OVERWRITE);
		$zip->addFromString('report.xml', '<feedback><report_metadata><org_name>Outlook.com</org_name><report_id>abc</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>societe.fr</domain><p>none</p></policy_published></feedback>');
		$zip->close();
		$data = file_get_contents($tmp);
		unlink($tmp);
		$raw = MessageFactory::multipart(['From' => 'dmarcreport@microsoft.com', 'To' => 'contact@societe.fr', 'Subject' => '[Preview] Report Domain: societe.fr Submitter: protection.outlook.com Report-ID: abc'], [
			['type' => 'application/zip', 'body' => $data, 'filename' => 'protection.outlook.com!societe.fr!1!2.xml.zip', 'encoding' => 'base64'],
		]);
		$report = DmarcReport::fromMessage(MimeParser::parse($raw));
		$this->assertSame('Outlook.com', $report?->orgName);

		$normal = MessageFactory::simple(['From' => 'a@b.fr', 'Subject' => 'Rapport mensuel des ventes']);
		$this->assertNull(DmarcReport::fromMessage(MimeParser::parse($normal)));
	}
}
