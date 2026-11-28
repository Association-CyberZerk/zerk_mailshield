<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Http;

use OCP\Http\Client\IClientService;

final class NextcloudHttpClient implements HttpClient {
	public function __construct(
		private readonly IClientService $clientService,
	) {
	}

	public function request(string $method, string $url, array $headers = [], string|array|null $body = null, bool $json = false, int $timeout = 20): HttpResult {
		$options = [
			'headers' => $headers + ['User-Agent' => 'CyberZerk-Mail-Shield/1.0'],
			'timeout' => $timeout,
			'connect_timeout' => min(10, $timeout),
			'http_errors' => false,
			'allow_redirects' => ['max' => 3, 'strict' => true, 'protocols' => ['https']],
			'nextcloud' => ['allow_local_address' => false],
		];
		if (is_array($body)) {
			if ($json) {
				$options['json'] = $body;
			} else {
				$options['form_params'] = $body;
			}
		} elseif (is_string($body)) {
			$options['body'] = $body;
		}
		$client = $this->clientService->newClient();
		try {
			$response = match (strtoupper($method)) {
				'GET' => $client->get($url, $options),
				'POST' => $client->post($url, $options),
				'DELETE' => $client->delete($url, $options),
				default => throw new \InvalidArgumentException('Unsupported method: ' . $method),
			};
		} catch (\OCP\Http\Client\LocalServerException $e) {
			throw new HttpException('Local address refused: ' . $url, 0, $e);
		} catch (\Exception $e) {
			throw new HttpException($e->getMessage(), 0, $e);
		}
		$content = $response->getBody();
		if (is_resource($content)) {
			$content = stream_get_contents($content, 5 * 1024 * 1024) ?: '';
		}
		return new HttpResult($response->getStatusCode(), (string)$content);
	}
}
