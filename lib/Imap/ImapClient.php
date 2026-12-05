<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Imap;

/**
 * Minimal, dependency-free IMAP4rev1 client covering what the app needs:
 * SELECT, UID SEARCH/FETCH/STORE/COPY/MOVE, LIST/CREATE/SUBSCRIBE.
 *
 * Mailbox names are given and returned in UTF-8; conversion to modified UTF-7 is internal.
 */
class ImapClient {
	/** @var resource|null */
	private $stream = null;
	private int $tagCounter = 0;
	/** @var list<string> */
	private array $capabilities = [];
	private ?string $delimiter = null;
	private ?string $selected = null;

	public function __construct(
		private readonly string $host,
		private readonly int $port,
		/** 'ssl' | 'starttls' | 'none' */
		private readonly string $security,
		private readonly string $user,
		private readonly string $password,
		private readonly int $timeout = 30,
		private readonly bool $verifyPeer = true,
	) {
	}

	public function __destruct() {
		$this->close();
	}

	public function connect(): void {
		if ($this->stream !== null) {
			return;
		}
		$context = stream_context_create(['ssl' => [
			'verify_peer' => $this->verifyPeer,
			'verify_peer_name' => $this->verifyPeer,
			'allow_self_signed' => !$this->verifyPeer,
			'peer_name' => $this->host,
			'SNI_enabled' => true,
		]]);
		$scheme = $this->security === 'ssl' ? 'ssl' : 'tcp';
		$errno = 0;
		$errstr = '';
		$stream = @stream_socket_client(
			sprintf('%s://%s:%d', $scheme, $this->host, $this->port),
			$errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context
		);
		if ($stream === false) {
			throw new ImapException(sprintf('Cannot connect to IMAP server %s:%d: %s', $this->host, $this->port, $errstr ?: 'error ' . $errno));
		}
		stream_set_timeout($stream, $this->timeout);
		$this->stream = $stream;

		$greeting = $this->readLine();
		if (!str_starts_with($greeting, '* OK') && !str_starts_with($greeting, '* PREAUTH')) {
			throw new ImapException('Unexpected IMAP greeting: ' . $greeting);
		}
		$this->capabilities = self::parseCapabilityLine($greeting);

		if ($this->security === 'starttls') {
			$this->command('STARTTLS');
			if (!@stream_socket_enable_crypto($this->stream, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
				throw new ImapException('STARTTLS negotiation failed');
			}
			$this->capabilities = [];
		}
		if ($this->capabilities === []) {
			$this->refreshCapabilities();
		}
		$this->login();
		$this->refreshCapabilities();
	}

	private function login(): void {
		if (in_array('AUTH=PLAIN', $this->capabilities, true)) {
			$payload = base64_encode("\0" . $this->user . "\0" . $this->password);
			if (in_array('SASL-IR', $this->capabilities, true)) {
				$this->command('AUTHENTICATE PLAIN ' . $payload, sensitive: true);
			} else {
				$this->command('AUTHENTICATE PLAIN', continuation: $payload, sensitive: true);
			}
			return;
		}
		if (in_array('LOGINDISABLED', $this->capabilities, true)) {
			throw new ImapException('The server refuses LOGIN without encryption');
		}
		$this->command('LOGIN ' . self::quote($this->user) . ' ' . self::quote($this->password), sensitive: true);
	}

	public function close(): void {
		if ($this->stream === null) {
			return;
		}
		try {
			$this->command('LOGOUT');
		} catch (\Throwable) {
			// ignore
		}
		@fclose($this->stream);
		$this->stream = null;
		$this->selected = null;
	}

	/** @return list<string> */
	public function capabilities(): array {
		return $this->capabilities;
	}

	public function hasCapability(string $cap): bool {
		return in_array(strtoupper($cap), $this->capabilities, true);
	}

	private function refreshCapabilities(): void {
		$resp = $this->command('CAPABILITY');
		foreach ($resp->untagged as $line) {
			if (str_starts_with(strtoupper($line->text), 'CAPABILITY ')) {
				$this->capabilities = array_values(array_filter(explode(' ', strtoupper(substr($line->text, 11)))));
			}
		}
		$caps = self::parseCapabilityLine($resp->tagLine);
		if ($caps !== []) {
			$this->capabilities = $caps;
		}
	}

	/** @return list<string> */
	private static function parseCapabilityLine(string $line): array {
		if (preg_match('/\[CAPABILITY ([^\]]+)\]/i', $line, $m)) {
			return array_values(array_filter(explode(' ', strtoupper($m[1]))));
		}
		return [];
	}

	// ---------------------------------------------------------------------------------------
	// Mailboxes
	// ---------------------------------------------------------------------------------------

	/** @return list<array{name: string, delimiter: string, flags: list<string>}> */
	public function listMailboxes(): array {
		$resp = $this->command('LIST "" "*"');
		$out = [];
		foreach ($resp->untagged as $line) {
			if (!preg_match('/^LIST \(([^)]*)\) (NIL|"(?:[^"\\\\]|\\\\.)*") (.*)$/is', $line->text, $m)) {
				continue;
			}
			$delim = strtoupper($m[2]) === 'NIL' ? '' : stripslashes(substr($m[2], 1, -1));
			$name = $line->resolveString(trim($m[3]));
			$out[] = [
				'name' => self::decodeMailbox($name),
				'delimiter' => $delim,
				'flags' => array_values(array_filter(explode(' ', $m[1]))),
			];
			if ($this->delimiter === null && $delim !== '') {
				$this->delimiter = $delim;
			}
		}
		return $out;
	}

	public function delimiter(): string {
		if ($this->delimiter === null) {
			$resp = $this->command('LIST "" ""');
			foreach ($resp->untagged as $line) {
				if (preg_match('/^LIST \([^)]*\) "((?:[^"\\\\]|\\\\.)*)"/i', $line->text, $m)) {
					$this->delimiter = stripslashes($m[1]);
				}
			}
			$this->delimiter ??= '/';
		}
		return $this->delimiter;
	}

	/**
	 * Create a mailbox (and its parents) if it does not exist yet, and subscribe to it
	 * so it shows up in Nextcloud Mail.
	 *
	 * @param string $path UTF-8 path using "/" as separator, e.g. "Personnes/Alice"
	 * @return string the real mailbox name on the server
	 */
	public function ensureMailbox(string $path, ?array $existing = null): string {
		$delim = $this->delimiter();
		$segments = array_values(array_filter(array_map('trim', explode('/', $path)), static fn ($s) => $s !== ''));
		if (strtoupper($segments[0] ?? '') === 'INBOX' && count($segments) === 1) {
			return 'INBOX';
		}
		$existing ??= array_column($this->listMailboxes(), 'name');
		$existingLower = array_map('mb_strtolower', $existing);
		// Servers with a personal namespace prefix (e.g. "INBOX.") need it on every new folder
		$prefix = $this->personalPrefix();
		$current = $prefix !== '' ? rtrim($prefix, $delim) : '';
		foreach ($segments as $segment) {
			$current = $current === '' ? $segment : $current . $delim . $segment;
			if (!in_array(mb_strtolower($current), $existingLower, true)) {
				try {
					$this->command('CREATE ' . self::quote(self::encodeMailbox($current)));
				} catch (ImapException $e) {
					if (!preg_match('/ALREADYEXISTS|already exists|existe/i', $e->getMessage())) {
						throw $e;
					}
				}
				try {
					$this->command('SUBSCRIBE ' . self::quote(self::encodeMailbox($current)));
				} catch (ImapException) {
					// not fatal
				}
				$existing[] = $current;
				$existingLower[] = mb_strtolower($current);
			}
		}
		return $current;
	}

	private ?string $personalPrefix = null;

	/** Personal namespace prefix (RFC 2342), e.g. "INBOX." on some Dovecot/Courier setups. */
	public function personalPrefix(): string {
		if ($this->personalPrefix !== null) {
			return $this->personalPrefix;
		}
		$this->personalPrefix = '';
		if ($this->hasCapability('NAMESPACE')) {
			try {
				$resp = $this->command('NAMESPACE');
				foreach ($resp->untagged as $line) {
					if (preg_match('/^NAMESPACE \(\("((?:[^"\\\\]|\\\\.)*)"/i', $line->text, $m)) {
						$this->personalPrefix = stripslashes($m[1]);
					}
				}
			} catch (ImapException) {
				// keep ''
			}
		}
		return $this->personalPrefix;
	}

	/**
	 * @return array{exists: int, uidvalidity: int, uidnext: int, permanentflags: list<string>}
	 */
	public function select(string $mailbox, bool $readOnly = false): array {
		$resp = $this->command(($readOnly ? 'EXAMINE ' : 'SELECT ') . self::quote(self::encodeMailbox($mailbox)));
		$info = ['exists' => 0, 'uidvalidity' => 0, 'uidnext' => 0, 'permanentflags' => []];
		foreach ($resp->untagged as $line) {
			$t = $line->text;
			if (preg_match('/^(\d+) EXISTS/i', $t, $m)) {
				$info['exists'] = (int)$m[1];
			} elseif (preg_match('/\[UIDVALIDITY (\d+)\]/i', $t, $m)) {
				$info['uidvalidity'] = (int)$m[1];
			} elseif (preg_match('/\[UIDNEXT (\d+)\]/i', $t, $m)) {
				$info['uidnext'] = (int)$m[1];
			} elseif (preg_match('/\[PERMANENTFLAGS \(([^)]*)\)\]/i', $t, $m)) {
				$info['permanentflags'] = array_values(array_filter(explode(' ', $m[1])));
			}
		}
		$this->selected = $mailbox;
		return $info;
	}

	public function selected(): ?string {
		return $this->selected;
	}

	// ---------------------------------------------------------------------------------------
	// Messages
	// ---------------------------------------------------------------------------------------

	/** @return list<int> */
	public function searchUids(string $criteria): array {
		$resp = $this->command('UID SEARCH ' . $criteria);
		$uids = [];
		foreach ($resp->untagged as $line) {
			if (preg_match('/^SEARCH\b(.*)$/i', $line->text, $m)) {
				foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $n) {
					if (ctype_digit($n)) {
						$uids[] = (int)$n;
					}
				}
			}
		}
		sort($uids);
		return $uids;
	}

	/** UIDs strictly greater than $lastUid ("n:*" always returns the highest UID, so filter). */
	public function uidsAfter(int $lastUid): array {
		return array_values(array_filter($this->searchUids('UID ' . ($lastUid + 1) . ':*'), static fn (int $u) => $u > $lastUid));
	}

	/**
	 * @param list<int> $uids
	 * @return array<int, array{flags: list<string>, size: int}>
	 */
	public function fetchMeta(array $uids): array {
		if ($uids === []) {
			return [];
		}
		$out = [];
		foreach (array_chunk($uids, 200) as $chunk) {
			$resp = $this->command('UID FETCH ' . implode(',', $chunk) . ' (UID FLAGS RFC822.SIZE)');
			foreach ($resp->untagged as $line) {
				if (!preg_match('/^\d+ FETCH \((.*)\)$/is', $line->text, $m)) {
					continue;
				}
				$uid = preg_match('/\bUID (\d+)/i', $m[1], $um) ? (int)$um[1] : null;
				if ($uid === null) {
					continue;
				}
				$flags = preg_match('/\bFLAGS \(([^)]*)\)/i', $m[1], $fm) ? array_values(array_filter(explode(' ', $fm[1]))) : [];
				$size = preg_match('/\bRFC822\.SIZE (\d+)/i', $m[1], $sm) ? (int)$sm[1] : 0;
				$out[$uid] = ['flags' => $flags, 'size' => $size];
			}
		}
		return $out;
	}

	/** Raw RFC 822 source, without setting \Seen. Truncated to $maxBytes when bigger. */
	public function fetchRaw(int $uid, int $maxBytes = 0): ?string {
		$section = $maxBytes > 0 ? sprintf('BODY.PEEK[]<0.%d>', $maxBytes) : 'BODY.PEEK[]';
		$resp = $this->command(sprintf('UID FETCH %d (UID %s)', $uid, $section));
		foreach ($resp->untagged as $line) {
			if (preg_match('/^\d+ FETCH \(/i', $line->text) && $line->literals !== []) {
				return $line->literals[count($line->literals) - 1];
			}
		}
		return null;
	}

	/** @param list<string> $flags */
	public function addFlags(int $uid, array $flags): void {
		$flags = array_values(array_filter($flags, static fn ($f) => preg_match('/^\\\\?[A-Za-z0-9$_\-.]+$/', $f) === 1));
		if ($flags !== []) {
			$this->command(sprintf('UID STORE %d +FLAGS.SILENT (%s)', $uid, implode(' ', $flags)));
		}
	}

	/** @param list<string> $flags */
	public function removeFlags(int $uid, array $flags): void {
		$flags = array_values(array_filter($flags, static fn ($f) => preg_match('/^\\\\?[A-Za-z0-9$_\-.]+$/', $f) === 1));
		if ($flags !== []) {
			$this->command(sprintf('UID STORE %d -FLAGS.SILENT (%s)', $uid, implode(' ', $flags)));
		}
	}

	/** Copy a message; returns its UID in the destination when the server supports UIDPLUS. */
	public function copy(int $uid, string $destination): ?int {
		$resp = $this->command(sprintf('UID COPY %d %s', $uid, self::quote(self::encodeMailbox($destination))));
		return self::copyUid($resp, $uid);
	}

	/** Move a message (RFC 6851 MOVE, or COPY + \Deleted + EXPUNGE fallback). */
	public function move(int $uid, string $destination): ?int {
		if ($this->hasCapability('MOVE')) {
			$resp = $this->command(sprintf('UID MOVE %d %s', $uid, self::quote(self::encodeMailbox($destination))));
			return self::copyUid($resp, $uid);
		}
		$newUid = $this->copy($uid, $destination);
		$this->addFlags($uid, ['\\Deleted']);
		if ($this->hasCapability('UIDPLUS')) {
			$this->command(sprintf('UID EXPUNGE %d', $uid));
		} else {
			$this->command('EXPUNGE');
		}
		return $newUid;
	}

	private static function copyUid(ImapResponse $resp, int $srcUid): ?int {
		$lines = array_merge([$resp->tagLine], array_map(static fn (ImapLine $l) => $l->text, $resp->untagged));
		foreach ($lines as $text) {
			if (preg_match('/\[COPYUID \d+ ([\d:,]+) ([\d:,]+)\]/i', $text, $m)) {
				$src = self::expandSet($m[1]);
				$dst = self::expandSet($m[2]);
				$idx = array_search($srcUid, $src, true);
				if ($idx !== false && isset($dst[$idx])) {
					return $dst[$idx];
				}
				return $dst[0] ?? null;
			}
		}
		return null;
	}

	/** @return list<int> */
	private static function expandSet(string $set): array {
		$out = [];
		foreach (explode(',', $set) as $piece) {
			if (str_contains($piece, ':')) {
				[$a, $b] = array_map('intval', explode(':', $piece));
				for ($i = min($a, $b); $i <= max($a, $b) && count($out) < 10000; $i++) {
					$out[] = $i;
				}
			} else {
				$out[] = (int)$piece;
			}
		}
		return $out;
	}

	public function renameMailbox(string $from, string $to): void {
		$this->command('RENAME ' . self::quote(self::encodeMailbox($from)) . ' ' . self::quote(self::encodeMailbox($to)));
		$this->selected = null;
	}

	public function deleteMailbox(string $name): void {
		try {
			$this->command('UNSUBSCRIBE ' . self::quote(self::encodeMailbox($name)));
		} catch (ImapException) {
			// not subscribed
		}
		$this->command('DELETE ' . self::quote(self::encodeMailbox($name)));
		$this->selected = null;
	}

	public function subscribe(string $name): void {
		try {
			$this->command('SUBSCRIBE ' . self::quote(self::encodeMailbox($name)));
		} catch (ImapException) {
			// not fatal
		}
	}

	/** Move every message of the selected mailbox to $destination. Returns the number moved. */
	public function moveAll(string $destination): int {
		$uids = $this->searchUids('ALL');
		if ($uids === []) {
			return 0;
		}
		$dest = self::quote(self::encodeMailbox($destination));
		if ($this->hasCapability('MOVE')) {
			$this->command('UID MOVE 1:* ' . $dest);
		} else {
			$this->command('UID COPY 1:* ' . $dest);
			$this->command('UID STORE 1:* +FLAGS.SILENT (\\Deleted)');
			$this->command('EXPUNGE');
		}
		return count($uids);
	}

	/** Find a message by Message-ID in the selected mailbox. */
	public function findByMessageId(string $messageId): ?int {
		$messageId = trim($messageId, '<>');
		// Sender-controlled: only printable ASCII is a valid Message-ID
		if ($messageId === '' || !preg_match('/^[\x21-\x7e]{1,250}$/', $messageId)) {
			return null;
		}
		$uids = $this->searchUids('HEADER Message-ID ' . self::quote('<' . $messageId . '>'));
		return $uids === [] ? null : max($uids);
	}

	// ---------------------------------------------------------------------------------------
	// Protocol
	// ---------------------------------------------------------------------------------------

	public function command(string $command, ?string $continuation = null, bool $sensitive = false): ImapResponse {
		if ($this->stream === null) {
			throw new ImapException('Not connected');
		}
		$tag = 'MG' . str_pad((string)++$this->tagCounter, 4, '0', STR_PAD_LEFT);
		$this->write($tag . ' ' . $command . "\r\n");
		$untagged = [];
		while (true) {
			$line = $this->readResponseLine();
			if (str_starts_with($line->text, '+')) {
				if ($continuation === null) {
					throw new ImapException('Unexpected continuation request from the server');
				}
				$this->write($continuation . "\r\n");
				$continuation = null;
				continue;
			}
			if (str_starts_with($line->text, '* ')) {
				$line->text = substr($line->text, 2);
				$untagged[] = $line;
				continue;
			}
			if (str_starts_with($line->text, $tag . ' ')) {
				$rest = substr($line->text, strlen($tag) + 1);
				$status = strtoupper(strtok($rest, ' ') ?: '');
				if ($status !== 'OK') {
					$shown = $sensitive ? preg_replace('/\s.*/', ' …', $command) : $command;
					throw new ImapException(sprintf('IMAP command refused (%s): %s', $shown, $rest));
				}
				return new ImapResponse($rest, $untagged);
			}
			// Unknown line (should not happen): ignore
		}
	}

	private function write(string $data): void {
		$len = strlen($data);
		$written = 0;
		while ($written < $len) {
			$n = @fwrite($this->stream, substr($data, $written));
			if ($n === false || $n === 0) {
				throw new ImapException('Cannot write to the IMAP server (connection lost)');
			}
			$written += $n;
		}
	}

	private function readLine(): string {
		$line = @fgets($this->stream, 1024 * 1024);
		if ($line === false) {
			$meta = stream_get_meta_data($this->stream);
			throw new ImapException(!empty($meta['timed_out']) ? 'IMAP timeout' : 'IMAP connection closed by the server');
		}
		return rtrim($line, "\r\n");
	}

	/** Read one logical response line, inlining {n} literals as placeholders. */
	private function readResponseLine(): ImapLine {
		$text = '';
		$literals = [];
		while (true) {
			$line = $this->readLine();
			if (preg_match('/\{(\d+)\+?\}$/', $line, $m)) {
				$n = (int)$m[1];
				$text .= substr($line, 0, -strlen($m[0])) . "\x00" . count($literals) . "\x00";
				$literals[] = $this->readBytes($n);
				continue;
			}
			$text .= $line;
			return new ImapLine($text, $literals);
		}
	}

	private function readBytes(int $n): string {
		$buf = '';
		while (strlen($buf) < $n) {
			$chunk = @fread($this->stream, min(65536, $n - strlen($buf)));
			if ($chunk === false || $chunk === '') {
				$meta = stream_get_meta_data($this->stream);
				if (!empty($meta['timed_out']) || feof($this->stream)) {
					throw new ImapException('IMAP read interrupted');
				}
				continue;
			}
			$buf .= $chunk;
		}
		return $buf;
	}

	public static function quote(string $s): string {
		// A CR or LF would end the command early and let the rest run as a new one
		if (preg_match('/[\x00\r\n]/', $s)) {
			throw new ImapException('Refusing to send a control character to the IMAP server');
		}
		return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $s) . '"';
	}

	public static function encodeMailbox(string $utf8): string {
		if (strtoupper($utf8) === 'INBOX') {
			return 'INBOX';
		}
		$enc = mb_convert_encoding($utf8, 'UTF7-IMAP', 'UTF-8');
		return is_string($enc) ? $enc : $utf8;
	}

	public static function decodeMailbox(string $utf7): string {
		$dec = @mb_convert_encoding($utf7, 'UTF-8', 'UTF7-IMAP');
		return is_string($dec) && $dec !== '' ? $dec : $utf7;
	}
}
