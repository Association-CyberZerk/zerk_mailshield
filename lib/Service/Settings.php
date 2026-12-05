<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Service;

use OCA\ZerkMailShield\AppInfo\Application;
use OCP\IAppConfig;
use OCP\Security\ICrypto;

/**
 * Typed access to the app configuration. Secrets are encrypted with the instance secret
 * and flagged sensitive so they never show up in `occ config:list` or logs.
 */
class Settings {
	public const SECRETS = ['imap_password', 'smtp_password', 'vt_api_key', 'anyrun_api_key', 'urlhaus_api_key'];

	/** key => [type, default] */
	public const SCHEMA = [
		// NB: never use the key "enabled", Nextcloud stores the app's own enabled state under it
		'processing_enabled' => ['bool', false],
		'dry_run' => ['bool', false],
		// IMAP
		'imap_host' => ['string', ''],
		'imap_port' => ['int', 993],
		'imap_security' => ['string', 'ssl'],
		'imap_user' => ['string', ''],
		'imap_password' => ['secret', ''],
		'imap_verify_tls' => ['bool', true],
		'imap_inbox' => ['string', 'INBOX'],
		// SMTP, used for mailto: unsubscribe
		'smtp_host' => ['string', ''],
		'smtp_port' => ['int', 465],
		'smtp_security' => ['string', 'ssl'],
		'smtp_user' => ['string', ''],
		'smtp_password' => ['secret', ''],
		'smtp_from_alias' => ['bool', false],
		// Sorting
		'sort_enabled' => ['bool', true],
		'people_root' => ['string', 'People'],
		'unmatched_folder' => ['string', ''],
		'ignored_recipients' => ['list', []],
		'copy_to_all_recipients' => ['bool', true],
		'tags_enabled' => ['bool', true],
		// DMARC
		'dmarc_enabled' => ['bool', true],
		'dmarc_folder' => ['string', 'DMARC reports'],
		'dmarc_mark_seen' => ['bool', true],
		// Spam
		'quarantine_enabled' => ['bool', true],
		'quarantine_folder' => ['string', 'Quarantine'],
		'suspect_threshold' => ['int', 5],
		'spam_threshold' => ['int', 10],
		'internal_domains' => ['list', []],
		'allow_list' => ['list', []],
		'block_list' => ['list', []],
		'trusted_link_domains' => ['list', []],
		'authserv_id' => ['string', ''],
		// Rules: JSON list of {field: from|subject|to|any, contains: string, folder: string}
		'sort_rules' => ['string', '[]'],
		// Notifications
		'notify_quarantine' => ['string', 'dangerous'], // off | dangerous | all
		'weekly_digest' => ['bool', true],
		// Quarantine clean-up (days, 0 = never)
		'quarantine_retention_days' => ['int', 30],
		// URLhaus (abuse.ch)
		'urlhaus_api_key' => ['secret', ''],
		// VirusTotal
		'vt_check_attachments' => ['bool', true],
		'vt_api_key' => ['secret', ''],
		'vt_rate_per_minute' => ['int', 4],
		'vt_daily_quota' => ['int', 500],
		'vt_submit_unknown' => ['bool', true],
		'vt_malicious_threshold' => ['int', 2],
		// Advanced (not in the form): API base URLs, e.g. for Google Threat Intelligence or a test double
		'vt_api_base' => ['string', 'https://www.virustotal.com/api/v3'],
		'anyrun_api_base' => ['string', 'https://api.any.run/v1'],
		'urlhaus_api_base' => ['string', 'https://urlhaus-api.abuse.ch/v1'],
		// ANY.RUN
		'anyrun_api_key' => ['secret', ''],
		'anyrun_mode' => ['string', 'manual'], // off | manual | lookup | auto
		'anyrun_privacy' => ['string', 'bylink'],
		'anyrun_daily_quota' => ['int', 20],
		'anyrun_timeout' => ['int', 60],
		// Processing
		'poll_interval' => ['int', 300],
		'batch_size' => ['int', 40],
		'max_run_seconds' => ['int', 50],
		'max_message_bytes' => ['int', 15 * 1024 * 1024],
		'process_existing' => ['bool', false],
		'retention_days' => ['int', 90],
		'max_urls_per_message' => ['int', 8],
	];

	public function __construct(
		private readonly IAppConfig $config,
		private readonly ICrypto $crypto,
	) {
	}

	public function bool(string $key): bool {
		return $this->config->getValueBool(Application::APP_ID, $key, (bool)self::SCHEMA[$key][1], true);
	}

	public function int(string $key): int {
		return $this->config->getValueInt(Application::APP_ID, $key, (int)self::SCHEMA[$key][1], true);
	}

	public function string(string $key): string {
		$type = self::SCHEMA[$key][0] ?? 'string';
		if ($type === 'secret') {
			return $this->secret($key);
		}
		return $this->config->getValueString(Application::APP_ID, $key, (string)self::SCHEMA[$key][1], true);
	}

	/** @return list<string> */
	public function list(string $key): array {
		$raw = $this->config->getValueString(Application::APP_ID, $key, '', true);
		return self::parseList($raw);
	}

	/** @return list<string> */
	public static function parseList(string $raw): array {
		$items = preg_split('/[\s,;]+/', strtolower($raw)) ?: [];
		return array_values(array_unique(array_filter(array_map('trim', $items), static fn ($s) => $s !== '' && !str_starts_with($s, '#'))));
	}

	public function secret(string $key): string {
		$stored = $this->config->getValueString(Application::APP_ID, $key, '', true);
		if ($stored === '') {
			return '';
		}
		try {
			return $this->crypto->decrypt($stored);
		} catch (\Exception) {
			return '';
		}
	}

	public function hasSecret(string $key): bool {
		return $this->config->getValueString(Application::APP_ID, $key, '', true) !== '';
	}

	/**
	 * Save values coming from the admin form. Secrets are only replaced when a new
	 * non-empty value is given (the form never receives them back).
	 */
	public function save(array $values): void {
		foreach ($values as $key => $value) {
			if (!isset(self::SCHEMA[$key])) {
				continue;
			}
			[$type] = self::SCHEMA[$key];
			switch ($type) {
				case 'bool':
					$this->config->setValueBool(Application::APP_ID, $key, filter_var($value, FILTER_VALIDATE_BOOLEAN), true);
					break;
				case 'int':
					$this->config->setValueInt(Application::APP_ID, $key, max(0, (int)$value), true);
					break;
				case 'list':
					$list = is_array($value) ? $value : self::parseList((string)$value);
					$this->config->setValueString(Application::APP_ID, $key, implode("\n", $list), true);
					break;
				case 'secret':
					$value = (string)$value;
					if ($value === '__delete__') {
						$this->config->deleteKey(Application::APP_ID, $key);
					} elseif ($value !== '') {
						$this->config->setValueString(Application::APP_ID, $key, $this->crypto->encrypt($value), true, true);
					}
					break;
				default:
					// Single-line values (hosts, folders, users): control characters have no place there
					$this->config->setValueString(Application::APP_ID, $key, trim(preg_replace('/[\x00-\x1f\x7f]/', '', (string)$value) ?? ''), true);
			}
		}
	}

	/** Everything except secrets, for the admin page. */
	public function exportPublic(): array {
		$out = [];
		foreach (self::SCHEMA as $key => [$type]) {
			$out[$key] = match ($type) {
				'bool' => $this->bool($key),
				'int' => $this->int($key),
				'list' => implode("\n", $this->list($key)),
				'secret' => $this->hasSecret($key),
				default => $this->string($key),
			};
		}
		return $out;
	}

	// Runtime state (not part of the form)

	public function state(string $key, string $default = ''): string {
		return $this->config->getValueString(Application::APP_ID, 'state_' . $key, $default, true);
	}

	public function setState(string $key, string $value): void {
		$this->config->setValueString(Application::APP_ID, 'state_' . $key, $value, true);
	}

	public function smtpUser(): string {
		return $this->string('smtp_user') ?: $this->string('imap_user');
	}

	public function smtpPassword(): string {
		return $this->hasSecret('smtp_password') ? $this->secret('smtp_password') : $this->secret('imap_password');
	}
}
