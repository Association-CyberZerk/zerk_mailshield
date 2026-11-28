<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Settings;

use OCA\ZerkMailShield\AppInfo\Application;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\Settings\ISettings;
use OCP\Util;

class Admin implements ISettings {
	public function getForm(): TemplateResponse {
		Util::addStyle(Application::APP_ID, 'style');
		Util::addTranslations(Application::APP_ID);
		Util::addScript(Application::APP_ID, 'admin');
		return new TemplateResponse(Application::APP_ID, 'admin', [], '');
	}

	public function getSection(): string {
		return 'zerk_mailshield';
	}

	public function getPriority(): int {
		return 10;
	}
}
