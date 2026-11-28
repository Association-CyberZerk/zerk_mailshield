<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Smtp;

/**
 * Minimal SMTP submission client (implicit TLS on 465 or STARTTLS on 587, AUTH PLAIN/LOGIN).
 * Only used to send mailto: unsubscribe requests from the shared mailbox.
 */
class SmtpClient {
	/** @var resource|null */
	private $stream = null;
	/** @var list<string> */
	private array $extensions = [];

	public function __construct(
		private readonly string $host,
		private readonly int $port,
		private readonly string $security,
		private readonly string $user,
		private readonly string $password,
		private readonly int $timeout = 30,
		private readonly string $heloName = 'nextcloud.local',
		private readonly bool $verifyPeer = true,
	) {
	}

	/**
	 * @param list<string> $recipients
	 */
	public function send(string $from, array $recipients, string $rawMessage): void {
		$this->connect();
		try {
			$this->expect($this->cmd('MAIL FROM:<' . self::addr($from) . '>'), [250]);
			foreach ($recipients as $rcpt) {
				$this->expect($this->cmd('RCPT TO:<' . self::addr($rcpt) . '>'), [250, 251]);
			}
			$this->expect($this->cmd('DATA'), [354]);
			$data = str_replace(["\r\n", "\r"], "\n", $rawMessage);
			$data = preg_replace('/^\./m', '..', $data) ?? $data; // dot-stuffing
			$data = str_replace("\n", "\r\n", rtrim($data, "\n")) . "\r\n.\r\n";
			$this->write($data);
			$this->expect($this->read(), [250]);
			$this->cmd('QUIT');
		} finally {
			$this->disconnect();
		}
	}

	public function testConnection(): void {
		$this->connect();
		$this->cmd('QUIT');
		$this->disconnect();
	}

	private function connect(): void {
		$context = stream_context_create(['ssl' => [
			'verify_peer' => $this->verifyPeer,
			'verify_peer_name' => $this->verifyPeer,
			'allow_self_signed' => !$this->verifyPeer,
			'peer_name' => $this->host,
		]]);
		$scheme = $this->security === 'ssl' ? 'ssl' : 'tcp';
		$stream = @stream_socket_client(sprintf('%s://%s:%d', $scheme, $this->host, $this->port), $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $context);
		if ($stream === false) {
			throw new SmtpException(sprintf('Cannot connect to SMTP server %s:%d: %s', $this->host, $this->port, $errstr));
		}
		stream_set_timeout($stream, $this->timeout);
		$this->stream = $stream;
		$this->expect($this->read(), [220]);
		$this->ehlo();
		if ($this->security === 'starttls') {
			$this->expect($this->cmd('STARTTLS'), [220]);
			if (!@stream_socket_enable_crypto($this->stream, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
				throw new SmtpException('STARTTLS negotiation failed');
			}
			$this->ehlo();
		}
		if ($this->user !== '') {
			$auth = '';
			foreach ($this->extensions as $ext) {
				if (str_starts_with($ext, 'AUTH')) {
					$auth = $ext;
				}
			}
			if (str_contains($auth, 'PLAIN')) {
				$this->expect($this->cmd('AUTH PLAIN ' . base64_encode("\0" . $this->user . "\0" . $this->password), true), [235]);
			} else {
				$this->expect($this->cmd('AUTH LOGIN'), [334]);
				$this->expect($this->cmd(base64_encode($this->user), true), [334]);
				$this->expect($this->cmd(base64_encode($this->password), true), [235]);
			}
		}
	}

	private function ehlo(): void {
		$resp = $this->cmd('EHLO ' . $this->heloName);
		$this->expect($resp, [250]);
		$this->extensions = array_map(static fn ($l) => strtoupper(substr($l, 4)), $resp['lines']);
	}

	private function disconnect(): void {
		if ($this->stream !== null) {
			@fclose($this->stream);
			$this->stream = null;
		}
	}

	/** @return array{code: int, lines: list<string>, sensitive?: bool} */
	private function cmd(string $line, bool $sensitive = false): array {
		$this->write($line . "\r\n");
		$resp = $this->read();
		$resp['sensitive'] = $sensitive;
		return $resp;
	}

	/** @return array{code: int, lines: list<string>} */
	private function read(): array {
		$lines = [];
		while (true) {
			$line = @fgets($this->stream, 8192);
			if ($line === false) {
				throw new SmtpException('SMTP connection lost');
			}
			$line = rtrim($line, "\r\n");
			$lines[] = $line;
			if (strlen($line) < 4 || $line[3] !== '-') {
				return ['code' => (int)substr($line, 0, 3), 'lines' => $lines];
			}
		}
	}

	private function write(string $data): void {
		if (@fwrite($this->stream, $data) === false) {
			throw new SmtpException('Cannot write to the SMTP server');
		}
	}

	/** @param array{code: int, lines: list<string>} $resp */
	private function expect(array $resp, array $codes): void {
		if (!in_array($resp['code'], $codes, true)) {
			throw new SmtpException('The SMTP server refused: ' . implode(' ', $resp['lines']));
		}
	}

	private static function addr(string $email): string {
		$email = trim($email);
		if (!preg_match('/^[^\s<>@]+@[^\s<>@]+$/', $email)) {
			throw new SmtpException('Invalid address: ' . $email);
		}
		return $email;
	}

	/**
	 * Build a small plain-text message.
	 */
	public static function buildMessage(string $from, string $to, string $subject, string $body, string $domain): string {
		$encodedSubject = preg_match('/[^\x20-\x7E]/', $subject) ? '=?UTF-8?B?' . base64_encode($subject) . '?=' : $subject;
		$headers = [
			'Date: ' . date(DATE_RFC2822),
			'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $domain . '>',
			'From: ' . $from,
			'To: ' . $to,
			'Subject: ' . $encodedSubject,
			'MIME-Version: 1.0',
			'Content-Type: text/plain; charset=utf-8',
			'Content-Transfer-Encoding: 8bit',
			'Auto-Submitted: auto-generated',
			'X-Mailer: CyberZerk Mail Shield',
		];
		return implode("\r\n", $headers) . "\r\n\r\n" . $body . "\r\n";
	}
}
