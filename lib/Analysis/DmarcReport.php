<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\MimePart;
use OCA\ZerkMailShield\Mail\ParsedMessage;

/**
 * Detects DMARC aggregate (rua) / forensic (ruf) reports and SMTP TLS reports,
 * and summarises aggregate XML reports.
 */
final class DmarcReport {
	public const KIND_AGGREGATE = 'aggregate';
	public const KIND_FORENSIC = 'forensic';
	public const KIND_TLSRPT = 'tlsrpt';

	private const MAX_XML_BYTES = 20 * 1024 * 1024;

	/**
	 * @param list<array{ip: string, count: int, disposition: string, dkim: string, spf: string, headerFrom: string}> $records
	 */
	public function __construct(
		public readonly string $kind,
		public readonly string $orgName = '',
		public readonly string $reportId = '',
		public readonly string $domain = '',
		public readonly int $dateBegin = 0,
		public readonly int $dateEnd = 0,
		public readonly string $policy = '',
		public readonly array $records = [],
	) {
	}

	public static function detectKind(ParsedMessage $message): ?string {
		$subject = $message->subject();
		$root = $message->root;
		if ($root->contentType === 'multipart/report') {
			$rt = strtolower($root->contentTypeParams['report-type'] ?? '');
			if ($rt === 'feedback-report') {
				foreach ($message->leaves() as $leaf) {
					if ($leaf->contentType === 'message/feedback-report' && preg_match('/feedback-type:\s*auth-failure/i', $leaf->decodedBody())) {
						return self::KIND_FORENSIC;
					}
				}
			}
			if ($rt === 'tlsrpt') {
				return self::KIND_TLSRPT;
			}
		}
		foreach ($message->leaves() as $leaf) {
			if (str_starts_with($leaf->contentType, 'application/tlsrpt')) {
				return self::KIND_TLSRPT;
			}
			$name = strtolower($leaf->filename() ?? '');
			// receiver!policy-domain!begin!end[!unique-id].xml[.gz|.zip]  (RFC 7489 §7.2.1.1)
			if (preg_match('/^[^!]+![^!]+!\d+!\d+(![^.]+)?\.(xml|xml\.gz|zip|gz)$/', $name)) {
				return self::KIND_AGGREGATE;
			}
			// RFC 8460 TLS reports: sender!policy-domain!begin!end!id.json.gz
			if (preg_match('/![^!]+!\d+!\d+.*\.json(\.gz)?$/', $name)) {
				return self::KIND_TLSRPT;
			}
		}
		if (preg_match('/^\s*(\[[^\]]*\]\s*)?report\s+domain:\s*\S+.*(submitter|report-id)/i', $subject)) {
			return self::KIND_AGGREGATE;
		}
		if (preg_match('/^\s*report\s+domain:.*submitter:.*/i', $subject) && preg_match('/tls/i', $subject)) {
			return self::KIND_TLSRPT;
		}
		if (preg_match('/dmarc\s+(aggregate\s+)?report|rapport\s+dmarc/i', $subject)) {
			return self::KIND_AGGREGATE;
		}
		return null;
	}

	public static function fromMessage(ParsedMessage $message): ?self {
		$kind = self::detectKind($message);
		if ($kind === null) {
			return null;
		}
		if ($kind !== self::KIND_AGGREGATE) {
			return new self($kind);
		}
		foreach ($message->leaves() as $leaf) {
			$xml = self::extractXml($leaf);
			if ($xml !== null) {
				$report = self::parseAggregateXml($xml);
				if ($report !== null) {
					return $report;
				}
			}
		}
		return new self($kind);
	}

	private static function extractXml(MimePart $part): ?string {
		$name = strtolower($part->filename() ?? '');
		$type = $part->contentType;
		$data = null;
		$looksGzip = str_ends_with($name, '.gz') || in_array($type, ['application/gzip', 'application/x-gzip'], true);
		$looksZip = str_ends_with($name, '.zip') || in_array($type, ['application/zip', 'application/x-zip-compressed'], true);
		$looksXml = str_ends_with($name, '.xml') || in_array($type, ['text/xml', 'application/xml'], true);
		if (!$looksGzip && !$looksZip && !$looksXml) {
			return null;
		}
		$body = $part->decodedBody();
		if ($looksGzip || str_starts_with($body, "\x1f\x8b")) {
			$data = @gzdecode($body, self::MAX_XML_BYTES);
		} elseif ($looksZip || str_starts_with($body, "PK\x03\x04")) {
			$data = self::unzipFirstXml($body);
		} else {
			$data = $body;
		}
		return is_string($data) && $data !== '' ? $data : null;
	}

	private static function unzipFirstXml(string $zipData): ?string {
		if (!class_exists(\ZipArchive::class)) {
			return null;
		}
		$tmp = tempnam(sys_get_temp_dir(), 'mgdmarc');
		if ($tmp === false) {
			return null;
		}
		try {
			file_put_contents($tmp, $zipData);
			$zip = new \ZipArchive();
			if ($zip->open($tmp) !== true) {
				return null;
			}
			for ($i = 0; $i < $zip->numFiles; $i++) {
				$stat = $zip->statIndex($i);
				if ($stat === false || $stat['size'] > self::MAX_XML_BYTES) {
					continue;
				}
				if (str_ends_with(strtolower($stat['name']), '.xml')) {
					$content = $zip->getFromIndex($i, self::MAX_XML_BYTES);
					$zip->close();
					return $content === false ? null : $content;
				}
			}
			$zip->close();
			return null;
		} finally {
			@unlink($tmp);
		}
	}

	public static function parseAggregateXml(string $xml): ?self {
		if (strlen($xml) > self::MAX_XML_BYTES) {
			return null;
		}
		$prev = libxml_use_internal_errors(true);
		// LIBXML_NONET + no LIBXML_NOENT: external entities are not loaded (XXE safe)
		$doc = simplexml_load_string($xml, \SimpleXMLElement::class, LIBXML_NONET | LIBXML_COMPACT);
		libxml_clear_errors();
		libxml_use_internal_errors($prev);
		if ($doc === false || $doc->getName() !== 'feedback') {
			return null;
		}
		$meta = $doc->report_metadata;
		$policy = $doc->policy_published;
		$records = [];
		foreach ($doc->record as $record) {
			$row = $record->row;
			$records[] = [
				'ip' => (string)$row->source_ip,
				'count' => (int)$row->count,
				'disposition' => (string)$row->policy_evaluated->disposition,
				'dkim' => (string)$row->policy_evaluated->dkim,
				'spf' => (string)$row->policy_evaluated->spf,
				'headerFrom' => (string)$record->identifiers->header_from,
			];
		}
		return new self(
			self::KIND_AGGREGATE,
			trim((string)$meta->org_name),
			trim((string)$meta->report_id),
			strtolower(trim((string)$policy->domain)),
			(int)$meta->date_range->begin,
			(int)$meta->date_range->end,
			trim((string)$policy->p),
			$records,
		);
	}

	public function totalMessages(): int {
		return array_sum(array_column($this->records, 'count'));
	}

	/** Messages passing DMARC (aligned DKIM or aligned SPF pass). */
	public function passingMessages(): int {
		$n = 0;
		foreach ($this->records as $r) {
			if ($r['dkim'] === 'pass' || $r['spf'] === 'pass') {
				$n += $r['count'];
			}
		}
		return $n;
	}

	/** @return list<array{ip: string, count: int}> sources failing DMARC, biggest first */
	public function failingSources(int $limit = 10): array {
		$by = [];
		foreach ($this->records as $r) {
			if ($r['dkim'] !== 'pass' && $r['spf'] !== 'pass') {
				$by[$r['ip']] = ($by[$r['ip']] ?? 0) + $r['count'];
			}
		}
		arsort($by);
		$out = [];
		foreach (array_slice($by, 0, $limit, true) as $ip => $count) {
			$out[] = ['ip' => (string)$ip, 'count' => $count];
		}
		return $out;
	}
}
