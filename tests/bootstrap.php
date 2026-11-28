<?php

declare(strict_types=1);

// Unit tests only cover the Nextcloud-independent code (lib/Mail, lib/Analysis, lib/Imap…),
// so a tiny PSR-4 autoloader is enough. Use composer's autoloader when it exists.
if (is_file(__DIR__ . '/../vendor/autoload.php')) {
	require_once __DIR__ . '/../vendor/autoload.php';
}
spl_autoload_register(static function (string $class): void {
	foreach (['OCA\\ZerkMailShield\\Tests\\' => __DIR__ . '/', 'OCA\\ZerkMailShield\\' => __DIR__ . '/../lib/'] as $prefix => $dir) {
		if (str_starts_with($class, $prefix)) {
			$file = $dir . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
			if (is_file($file)) {
				require_once $file;
			}
			return;
		}
	}
});
