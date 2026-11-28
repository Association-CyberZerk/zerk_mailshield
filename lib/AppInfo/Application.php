<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\AppInfo;

use OCA\ZerkMailShield\Http\HttpClient;
use OCA\ZerkMailShield\Http\NextcloudHttpClient;
use OCA\ZerkMailShield\Notification\Notifier;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IRegistrationContext;

class Application extends App implements IBootstrap {
	public const APP_ID = 'zerk_mailshield';

	public function __construct(array $urlParams = []) {
		parent::__construct(self::APP_ID, $urlParams);
	}

	public function register(IRegistrationContext $context): void {
		$context->registerServiceAlias(HttpClient::class, NextcloudHttpClient::class);
		$context->registerNotifierService(Notifier::class);
	}

	public function boot(IBootContext $context): void {
	}
}
