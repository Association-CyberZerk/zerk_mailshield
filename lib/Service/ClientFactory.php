<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Imap\ImapClient;
use OCA\ZerkMailShield\Imap\ImapException;
use OCA\ZerkMailShield\Smtp\SmtpClient;

class ClientFactory {
	public function __construct(
		private readonly Settings $settings,
	) {
	}

	public function imap(): ImapClient {
		$user = $this->settings->string('imap_user');
		$password = $this->settings->secret('imap_password');
		if ($user === '' || $password === '') {
			throw new ImapException('The IMAP account is not configured');
		}
		return new ImapClient(
			$this->settings->string('imap_host'),
			$this->settings->int('imap_port'),
			$this->settings->string('imap_security'),
			$user,
			$password,
			30,
			$this->settings->bool('imap_verify_tls'),
		);
	}

	/**
	 * Run $fn with a connected session, closing it afterwards.
	 *
	 * @template T
	 * @param callable(MailboxSession): T $fn
	 * @return T
	 */
	public function withSession(callable $fn): mixed {
		$imap = $this->imap();
		$imap->connect();
		$session = new MailboxSession($imap);
		try {
			return $fn($session);
		} finally {
			$session->close();
		}
	}

	public function smtp(): SmtpClient {
		return new SmtpClient(
			$this->settings->string('smtp_host'),
			$this->settings->int('smtp_port'),
			$this->settings->string('smtp_security'),
			$this->settings->smtpUser(),
			$this->settings->smtpPassword(),
			30,
			gethostname() ?: 'localhost',
			$this->settings->bool('imap_verify_tls'),
		);
	}
}
