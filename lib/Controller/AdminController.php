<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Controller;

use OCA\ZerkMailShield\AppInfo\Application;
use OCA\ZerkMailShield\Analysis\SortRules;
use OCA\ZerkMailShield\Db\AliasMapper;
use OCA\ZerkMailShield\Service\AliasDirectory;
use OCA\ZerkMailShield\Service\DiagnosticsService;
use OCA\ZerkMailShield\Service\MailboxProcessor;
use OCA\ZerkMailShield\Service\Settings;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IUserManager;

/**
 * Administrators only (no #[NoAdminRequired] on purpose).
 */
class AdminController extends Controller {
	public function __construct(
		IRequest $request,
		private readonly Settings $settings,
		private readonly AliasMapper $aliasMapper,
		private readonly AliasDirectory $aliases,
		private readonly DiagnosticsService $diagnostics,
		private readonly MailboxProcessor $processor,
		private readonly IUserManager $userManager,
		private readonly IL10N $l,
	) {
		parent::__construct(Application::APP_ID, $request);
	}

	public function getSettings(): JSONResponse {
		return new JSONResponse([
			'settings' => $this->settings->exportPublic(),
			'aliases' => array_map(fn ($a) => $a->jsonSerialize() + ['effectiveFolder' => $this->aliases->folderFor($a->getAlias())], $this->aliasMapper->findAll()),
			'state' => [
				'lastRunAt' => (int)$this->settings->state('last_run_at', '0'),
				'lastRun' => json_decode($this->settings->state('last_run', '{}'), true) ?: [],
				'lastError' => $this->settings->state('last_error'),
				'cursor' => $this->settings->state('last_uid', ''),
			],
		]);
	}

	public function saveSettings(array $settings = [], ?array $aliases = null): JSONResponse {
		$errors = [];
		foreach (['imap_security', 'smtp_security'] as $k) {
			if (isset($settings[$k]) && !in_array($settings[$k], ['ssl', 'starttls', 'none'], true)) {
				$errors[] = $k;
			}
		}
		if (isset($settings['anyrun_mode']) && !in_array($settings['anyrun_mode'], ['off', 'manual', 'lookup', 'auto'], true)) {
			$errors[] = 'anyrun_mode';
		}
		if (isset($settings['anyrun_privacy']) && !in_array($settings['anyrun_privacy'], ['public', 'bylink', 'owner', 'byteam'], true)) {
			$errors[] = 'anyrun_privacy';
		}
		if (isset($settings['notify_quarantine']) && !in_array($settings['notify_quarantine'], ['off', 'dangerous', 'all'], true)) {
			$errors[] = 'notify_quarantine';
		}
		if (array_key_exists('sort_rules', $settings)) {
			$rules = is_array($settings['sort_rules']) ? $settings['sort_rules'] : (json_decode((string)$settings['sort_rules'], true) ?: []);
			$settings['sort_rules'] = json_encode(SortRules::sanitize($rules), JSON_UNESCAPED_UNICODE);
		}
		if ($errors !== []) {
			return new JSONResponse(['message' => $this->l->t('Invalid values: %s', [implode(', ', $errors)])], Http::STATUS_BAD_REQUEST);
		}
		$rebind = $this->secretsToReenter($settings);
		if ($rebind !== []) {
			return new JSONResponse(['message' => $this->l->t('Enter the password or key again to change its server or account: %s', [implode(', ', $rebind)])], Http::STATUS_BAD_REQUEST);
		}
		$this->settings->save($settings);
		if ($aliases !== null) {
			$rows = [];
			foreach ($aliases as $row) {
				$alias = strtolower(trim((string)($row['alias'] ?? '')));
				if ($alias === '') {
					continue;
				}
				if (!filter_var($alias, FILTER_VALIDATE_EMAIL)) {
					return new JSONResponse(['message' => $this->l->t('Invalid alias: %s', [$alias])], Http::STATUS_BAD_REQUEST);
				}
				$users = array_values(array_filter(array_map('trim', (array)($row['userIds'] ?? [])), fn ($u) => $u !== '' && $this->userManager->userExists($u)));
				$clean = static fn ($v): string => mb_substr(trim(preg_replace('/[\x00-\x1f\x7f]/', '', (string)$v) ?? ''), 0, 200);
				$rows[] = ['alias' => $alias, 'label' => $clean($row['label'] ?? ''), 'folder' => $clean($row['folder'] ?? ''), 'userIds' => $users];
			}
			$this->aliasMapper->replaceAll($rows);
			$this->aliases->reset();
		}
		return $this->getSettings();
	}

	/**
	 * Saved secrets are bound to their server: pointing a saved password or API key at another
	 * host would hand it over to that host, so changing the server requires typing it again.
	 *
	 * @return list<string> setting keys of the secrets that must be entered again
	 */
	private function secretsToReenter(array $settings): array {
		$typed = static fn (string $key): bool => trim((string)($settings[$key] ?? '')) !== '';
		$current = $this->settings->exportPublic();
		$changed = static function (array $keys) use ($settings, $current): bool {
			foreach ($keys as $key) {
				if (array_key_exists($key, $settings) && strtolower(trim((string)$settings[$key])) !== strtolower(trim((string)$current[$key]))) {
					return true;
				}
			}
			return false;
		};
		$missing = [];
		if ($changed(['imap_host', 'imap_port', 'imap_user', 'imap_security']) && $this->settings->hasSecret('imap_password') && !$typed('imap_password')) {
			$missing[] = 'imap_password';
		}
		// SMTP falls back to the IMAP password when it has none of its own
		$smtpSecret = $this->settings->hasSecret('smtp_password') ? 'smtp_password' : 'imap_password';
		if ($changed(['smtp_host', 'smtp_port', 'smtp_user', 'smtp_security']) && $this->settings->hasSecret($smtpSecret) && !$typed('smtp_password') && !$typed($smtpSecret)) {
			$missing[] = 'smtp_password';
		}
		foreach (['vt_api_key' => 'vt_api_base', 'urlhaus_api_key' => 'urlhaus_api_base', 'anyrun_api_key' => 'anyrun_api_base'] as $secret => $base) {
			if ($changed([$base]) && $this->settings->hasSecret($secret) && !$typed($secret)) {
				$missing[] = $secret;
			}
		}
		return $missing;
	}

	public function test(string $what): JSONResponse {
		return new JSONResponse($this->diagnostics->test($what));
	}

	public function run(bool $dryRun = false): JSONResponse {
		$lines = [];
		$summary = $this->processor->run(null, true, $dryRun ?: null, static function (string $l) use (&$lines): void {
			$lines[] = $l;
		});
		return new JSONResponse(['summary' => $summary->toArray(), 'log' => array_slice($lines, -100)]);
	}

	public function users(string $search = ''): JSONResponse {
		$out = [];
		foreach ($this->userManager->searchDisplayName($search, 20) as $user) {
			$out[] = ['id' => $user->getUID(), 'name' => $user->getDisplayName()];
		}
		return new JSONResponse($out);
	}
}
