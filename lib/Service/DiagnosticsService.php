<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\Scan\ScannerException;
use OCA\ZerkMailShield\Scan\ScannerFactory;
use OCP\IL10N;

/**
 * Connection tests for the admin page and `occ mailshield:check`.
 */
class DiagnosticsService {
	public const SERVICES = ['imap', 'smtp', 'virustotal', 'urlhaus', 'anyrun'];

	public function __construct(
		private readonly Settings $settings,
		private readonly ClientFactory $clients,
		private readonly ScannerFactory $scanners,
		private readonly QuotaService $quota,
		private readonly IL10N $l,
	) {
	}

	/** @return array{ok: bool, message: string, details?: array} */
	public function test(string $service): array {
		try {
			return match ($service) {
				'imap' => $this->imap(),
				'smtp' => $this->smtp(),
				'virustotal' => $this->virusTotal(),
				'urlhaus' => $this->urlhaus(),
				'anyrun' => $this->anyRun(),
				default => ['ok' => false, 'message' => $this->l->t('Unknown test')],
			};
		} catch (\Throwable $e) {
			return ['ok' => false, 'message' => $e->getMessage()];
		}
	}

	private function imap(): array {
		return $this->clients->withSession(function (MailboxSession $session): array {
			$folders = array_column($session->mailboxes(), 'name');
			$inbox = $session->imap->select($this->settings->string('imap_inbox') ?: 'INBOX');
			$capabilities = $session->imap->capabilities();
			sort($folders);
			return [
				'ok' => true,
				'message' => $this->l->t('Connected: %1$s message(s) in the inbox, %2$s folder(s). IMAP tags: %3$s. MOVE: %4$s.', [
					$inbox['exists'],
					count($folders),
					in_array('\\*', $inbox['permanentflags'], true) ? $this->l->t('supported') : $this->l->t('not supported'),
					in_array('MOVE', $capabilities, true) ? $this->l->t('yes') : $this->l->t('no'),
				]),
				'details' => ['folders' => $folders, 'capabilities' => $capabilities],
			];
		});
	}

	private function smtp(): array {
		$this->clients->smtp()->testConnection();
		return ['ok' => true, 'message' => $this->l->t('SMTP connection and authentication succeeded')];
	}

	private function virusTotal(): array {
		if (!$this->settings->hasSecret('vt_api_key')) {
			return ['ok' => false, 'message' => $this->l->t('No VirusTotal API key')];
		}
		$result = $this->scanners->virusTotal()->lookupDomain('example.com');
		$left = $this->quota->remainingToday('virustotal', $this->settings->int('vt_daily_quota'));
		return ['ok' => true, 'message' => $this->l->t('Valid key (example.com: %1$s). Requests left today: %2$s', [
			$result->verdict,
			$left === null ? $this->l->t('unlimited') : (string)$left,
		])];
	}

	private function urlhaus(): array {
		if (!$this->settings->hasSecret('urlhaus_api_key')) {
			return ['ok' => false, 'message' => $this->l->t('No URLhaus Auth-Key')];
		}
		$result = $this->scanners->urlhaus()->lookupHost('example.com');
		return ['ok' => true, 'message' => $this->l->t('Valid URLhaus key (example.com: %s)', [$result->verdict])];
	}

	private function anyRun(): array {
		if (!$this->settings->hasSecret('anyrun_api_key')) {
			return ['ok' => false, 'message' => $this->l->t('No ANY.RUN API key')];
		}
		try {
			$limits = $this->scanners->anyRun()->limits();
		} catch (ScannerException $e) {
			return ['ok' => false, 'message' => $this->l->t('ANY.RUN refused the key: %s (the API requires a paid plan)', [$e->getMessage()])];
		}
		return ['ok' => true, 'message' => $this->l->t('Valid ANY.RUN key'), 'details' => ['limits' => $limits]];
	}
}
