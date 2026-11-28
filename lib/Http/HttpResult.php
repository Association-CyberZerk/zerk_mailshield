<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Http;

final class HttpResult {
	public function __construct(
		public readonly int $status,
		public readonly string $body,
	) {
	}

	public function json(): array {
		$data = json_decode($this->body, true);
		return is_array($data) ? $data : [];
	}

	public function ok(): bool {
		return $this->status >= 200 && $this->status < 300;
	}
}
