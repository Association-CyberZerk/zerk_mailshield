<?php

declare(strict_types=1);

return [
	'routes' => [
		['name' => 'page#index', 'url' => '/', 'verb' => 'GET'],

		['name' => 'api#overview', 'url' => '/api/overview', 'verb' => 'GET'],
		['name' => 'api#messages', 'url' => '/api/messages', 'verb' => 'GET'],
		['name' => 'api#message', 'url' => '/api/messages/{id}', 'verb' => 'GET', 'requirements' => ['id' => '\d+']],
		['name' => 'api#unsubscribe', 'url' => '/api/messages/{id}/unsubscribe', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'api#confirmUnsubscribe', 'url' => '/api/messages/{id}/unsubscribe/confirm', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'api#release', 'url' => '/api/messages/{id}/release', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'api#quarantine', 'url' => '/api/messages/{id}/quarantine', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'api#rescan', 'url' => '/api/messages/{id}/rescan', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'api#newsletters', 'url' => '/api/newsletters', 'verb' => 'GET'],
		['name' => 'api#links', 'url' => '/api/links', 'verb' => 'GET'],
		['name' => 'api#checkLink', 'url' => '/api/links/check', 'verb' => 'POST'],
		['name' => 'api#sandboxLink', 'url' => '/api/links/{id}/sandbox', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'api#dmarcReports', 'url' => '/api/dmarc', 'verb' => 'GET'],

		['name' => 'admin#getSettings', 'url' => '/api/admin/settings', 'verb' => 'GET'],
		['name' => 'admin#saveSettings', 'url' => '/api/admin/settings', 'verb' => 'PUT'],
		['name' => 'admin#test', 'url' => '/api/admin/test/{what}', 'verb' => 'POST'],
		['name' => 'admin#run', 'url' => '/api/admin/run', 'verb' => 'POST'],
		['name' => 'admin#users', 'url' => '/api/admin/users', 'verb' => 'GET'],
	],
];
