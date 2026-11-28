<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Controller;

use OCA\ZerkMailShield\AppInfo\Application;
use OCA\ZerkMailShield\Service\AliasDirectory;
use OCA\ZerkMailShield\Service\LinkScanService;
use OCA\ZerkMailShield\Service\Settings;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\AppFramework\Services\IInitialState;
use OCP\IRequest;
use OCP\IUserSession;
use OCP\Util;

class PageController extends Controller {
	public function __construct(
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly IInitialState $initialState,
		private readonly AliasDirectory $aliases,
		private readonly Settings $settings,
		private readonly LinkScanService $linkScan,
	) {
		parent::__construct(Application::APP_ID, $request);
	}

	#[NoAdminRequired]
	#[NoCSRFRequired]
	public function index(): TemplateResponse {
		$uid = (string)$this->userSession->getUser()?->getUID();
		$isAdmin = $this->aliases->isAdmin($uid);
		$visible = $this->aliases->visibleAliasesFor($uid);
		$this->initialState->provideInitialState('state', [
			'isAdmin' => $isAdmin,
			'aliases' => $visible ?? $this->aliases->addresses(),
			'enabled' => $this->settings->bool('processing_enabled'),
			'dryRun' => $this->settings->bool('dry_run'),
			'virustotal' => $this->linkScan->vtEnabled(),
			'urlhaus' => $this->linkScan->urlhausEnabled(),
			'anyrun' => $this->linkScan->anyRunMode(),
			'folders' => [
				'quarantine' => $this->settings->string('quarantine_folder'),
				'dmarc' => $this->settings->string('dmarc_folder'),
				'people' => $this->settings->string('people_root'),
			],
		]);
		Util::addStyle(Application::APP_ID, 'style');
		Util::addTranslations(Application::APP_ID);
		Util::addScript(Application::APP_ID, 'main');
		return new TemplateResponse(Application::APP_ID, 'main');
	}
}
