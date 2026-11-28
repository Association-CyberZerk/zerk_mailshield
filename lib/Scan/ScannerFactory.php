<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Scan;

use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Service\Settings;

/**
 * Builds the reputation clients from the settings, so that the scanner and the
 * connection tests always talk to the same endpoints.
 */
class ScannerFactory {
	public function __construct(
		private readonly Settings $settings,
		private readonly HttpClient $http,
	) {
	}

	public function virusTotal(): VirusTotalClient {
		return new VirusTotalClient(
			$this->http,
			$this->settings->secret('vt_api_key'),
			max(1, $this->settings->int('vt_malicious_threshold')),
			$this->settings->string('vt_api_base') ?: VirusTotalClient::BASE,
		);
	}

	public function urlhaus(): UrlhausClient {
		return new UrlhausClient(
			$this->http,
			$this->settings->secret('urlhaus_api_key'),
			$this->settings->string('urlhaus_api_base') ?: UrlhausClient::BASE,
		);
	}

	public function anyRun(): AnyRunClient {
		return new AnyRunClient(
			$this->http,
			$this->settings->secret('anyrun_api_key'),
			$this->settings->string('anyrun_privacy') ?: 'bylink',
			$this->settings->string('anyrun_api_base') ?: AnyRunClient::BASE,
		);
	}
}
