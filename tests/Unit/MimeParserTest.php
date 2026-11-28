<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Tests\Unit;

use OCA\ZerkMailShield\Mail\AddressParser;
use OCA\ZerkMailShield\Mail\HeaderDecoder;
use OCA\ZerkMailShield\Mail\MimeParser;
use PHPUnit\Framework\TestCase;

class MimeParserTest extends TestCase {
	public function testEncodedSubjectAndFoldedHeaders(): void {
		$raw = "Subject: =?UTF-8?B?UsOpdW5pb24gZGUg?=\r\n =?UTF-8?Q?l=C3=A9quipe?=\r\nFrom: =?ISO-8859-1?Q?Ren=E9_Dupont?= <Rene@Example.FR>\r\n\r\nCorps";
		$m = MimeParser::parse($raw);
		$this->assertSame('Réunion de léquipe', $m->subject());
		$this->assertSame('René Dupont', $m->from()?->name);
		$this->assertSame('rene@example.fr', $m->from()?->email);
		$this->assertSame(['Corps'], $m->textBodies());
	}

	public function testMultipartWithLatin1HtmlAndAttachment(): void {
		$raw = MessageFactory::multipart(['From' => 'a@b.fr', 'Subject' => 'x'], [
			['type' => 'multipart/alternative; boundary="inner"', 'body' => "--inner\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nTexte é\r\n--inner\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>Caf=E9 <a href=3D\"https://exemple.fr/a\">lien</a></p>\r\n--inner--"],
			['type' => 'application/pdf; name="facture.pdf"', 'body' => '%PDF-1.4 fake', 'filename' => 'facture.pdf', 'encoding' => 'base64'],
		]);
		$m = MimeParser::parse($raw);
		$this->assertSame(['Texte é'], $m->textBodies());
		$this->assertStringContainsString('Café', $m->htmlBodies()[0]);
		$atts = $m->attachments();
		$this->assertCount(1, $atts);
		$this->assertSame('facture.pdf', $atts[0]->filename());
		$this->assertSame('%PDF-1.4 fake', $atts[0]->decodedBody());
	}

	public function testRfc2231Filename(): void {
		[$v, $p] = HeaderDecoder::parseParams("attachment; filename*0*=UTF-8''r%C3%A9sum; filename*1*=%C3%A9.pdf");
		$this->assertSame('attachment', $v);
		$this->assertSame('résumé.pdf', $p['filename']);
		[, $p2] = HeaderDecoder::parseParams('text/plain; charset="utf-8"; name="a\\"b.txt"');
		$this->assertSame('a"b.txt', $p2['name']);
	}

	public function testAddressLists(): void {
		$list = AddressParser::parse('"Doe, John" <John@Example.com>, jane@example.com (Jane D), Equipe: a@x.fr, b@x.fr;, <c@y.fr>');
		$this->assertSame(['john@example.com', 'jane@example.com', 'a@x.fr', 'b@x.fr', 'c@y.fr'], array_map(fn ($a) => $a->email, $list));
		$this->assertSame('Doe, John', $list[0]->name);
		$this->assertSame('Jane D', $list[1]->name);
		$this->assertSame([], AddressParser::parse('undisclosed-recipients:;'));
	}

	public function testTruncatedMultipartDoesNotCrash(): void {
		$raw = "Content-Type: multipart/mixed; boundary=zz\r\n\r\n--zz\r\nContent-Type: text/plain\r\n\r\nhello";
		$m = MimeParser::parse($raw);
		$this->assertSame(['hello'], $m->textBodies());
	}
}
