<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

final class Charset {
	private const ALIASES = [
		'utf8' => 'UTF-8',
		'us-ascii' => 'UTF-8',
		'ascii' => 'UTF-8',
		'latin1' => 'ISO-8859-1',
		'latin-1' => 'ISO-8859-1',
		'cp1252' => 'Windows-1252',
		'win-1252' => 'Windows-1252',
		'ks_c_5601-1987' => 'UHC',
		'gb2312' => 'GB18030',
		'gbk' => 'GB18030',
	];

	public static function toUtf8(string $data, string $charset): string {
		$charset = strtolower(trim($charset, " \t\"'"));
		$target = self::ALIASES[$charset] ?? $charset;
		if ($target === '' || strtoupper($target) === 'UTF-8') {
			return mb_scrub($data, 'UTF-8');
		}
		$encodings = array_map('strtolower', mb_list_encodings());
		if (in_array(strtolower($target), $encodings, true)) {
			$out = @mb_convert_encoding($data, 'UTF-8', $target);
			if (is_string($out)) {
				return $out;
			}
		}
		$out = @iconv($target, 'UTF-8//IGNORE', $data);
		if (is_string($out)) {
			return $out;
		}
		return mb_scrub($data, 'UTF-8');
	}
}
