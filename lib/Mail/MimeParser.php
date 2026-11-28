<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

/**
 * Dependency-free MIME parser, sufficient for analysis (not for re-serialisation).
 */
final class MimeParser {
	private const MAX_DEPTH = 12;
	private const MAX_PARTS = 500;

	private int $partCount = 0;

	public static function parse(string $raw): ParsedMessage {
		$parser = new self();
		$raw = str_replace("\r\n", "\n", $raw);
		return new ParsedMessage($parser->parsePart($raw, 0), strlen($raw));
	}

	private function parsePart(string $raw, int $depth, string $defaultType = 'text/plain'): MimePart {
		$part = new MimePart();
		$this->partCount++;

		[$headerBlock, $body] = self::splitHeaderBody($raw);
		$part->headers = self::parseHeaders($headerBlock);
		$part->rawBody = $body;

		$ct = $part->header('content-type');
		if ($ct !== null) {
			[$type, $params] = HeaderDecoder::parseParams($ct);
			$part->contentType = $type !== '' && str_contains($type, '/') ? $type : $defaultType;
			$part->contentTypeParams = $params;
		} else {
			$part->contentType = $defaultType;
		}
		$cd = $part->header('content-disposition');
		if ($cd !== null) {
			[$disp, $dparams] = HeaderDecoder::parseParams($cd);
			$part->disposition = $disp;
			$part->dispositionParams = $dparams;
		}
		$cte = $part->header('content-transfer-encoding');
		if ($cte !== null) {
			$part->transferEncoding = strtolower(trim($cte));
		}

		if ($depth >= self::MAX_DEPTH || $this->partCount > self::MAX_PARTS) {
			return $part;
		}

		if ($part->isMultipart() && isset($part->contentTypeParams['boundary'])) {
			$childDefault = $part->contentType === 'multipart/digest' ? 'message/rfc822' : 'text/plain';
			foreach (self::splitMultipart($body, $part->contentTypeParams['boundary']) as $chunk) {
				$part->children[] = $this->parsePart($chunk, $depth + 1, $childDefault);
				if ($this->partCount > self::MAX_PARTS) {
					break;
				}
			}
		} elseif ($part->contentType === 'message/rfc822' && $part->disposition !== 'attachment') {
			$inner = str_replace("\r\n", "\n", $part->decodedBody());
			$part->embedded = new ParsedMessage($this->parsePart($inner, $depth + 1), strlen($inner));
		}
		return $part;
	}

	/** @return array{0: string, 1: string} */
	private static function splitHeaderBody(string $raw): array {
		if (str_starts_with($raw, "\n")) {
			return ['', substr($raw, 1)];
		}
		$pos = strpos($raw, "\n\n");
		if ($pos === false) {
			// headers only, or body only (no colon on the first line)
			if (preg_match('/^[!-9;-~]+:/', $raw)) {
				return [$raw, ''];
			}
			return ['', $raw];
		}
		return [substr($raw, 0, $pos), substr($raw, $pos + 2)];
	}

	/** @return array<string, list<string>> */
	public static function parseHeaders(string $block): array {
		$headers = [];
		$current = null;
		foreach (explode("\n", $block) as $line) {
			if ($line === '') {
				continue;
			}
			if (($line[0] === ' ' || $line[0] === "\t") && $current !== null) {
				$idx = count($headers[$current]) - 1;
				$headers[$current][$idx] .= ' ' . ltrim($line);
				continue;
			}
			$colon = strpos($line, ':');
			if ($colon === false || $colon === 0) {
				continue;
			}
			$name = strtolower(trim(substr($line, 0, $colon)));
			$headers[$name][] = trim(substr($line, $colon + 1));
			$current = $name;
		}
		return $headers;
	}

	/** @return list<string> */
	private static function splitMultipart(string $body, string $boundary): array {
		$delim = '--' . $boundary;
		$lines = explode("\n", $body);
		$chunks = [];
		$buf = null;
		foreach ($lines as $line) {
			$trimmed = rtrim($line, " \t");
			if ($trimmed === $delim . '--') {
				if ($buf !== null) {
					$chunks[] = implode("\n", $buf);
				}
				$buf = null;
				break;
			}
			if ($trimmed === $delim) {
				if ($buf !== null) {
					$chunks[] = implode("\n", $buf);
				}
				$buf = [];
				continue;
			}
			if ($buf !== null) {
				$buf[] = $line;
			}
		}
		if ($buf !== null && $buf !== []) {
			$chunks[] = implode("\n", $buf); // truncated message without closing delimiter
		}
		return $chunks;
	}
}
