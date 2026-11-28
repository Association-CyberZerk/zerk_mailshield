<?php

declare(strict_types=1);

/**
 * Keeps the translations in l10n/ in sync with the source code.
 *
 *   php scripts/l10n.php check   list strings missing from l10n/*.json (exit code 1 if any)
 *   php scripts/l10n.php build   regenerate l10n/*.js from l10n/*.json
 */

const APP = 'zerk_mailshield';
$root = dirname(__DIR__);

function sourceStrings(string $root): array {
	$strings = [];
	$unquote = static fn (string $s, string $q) => str_replace(['\\' . $q, '\\\\'], [$q, '\\'], $s);
	$sq = "'((?:[^'\\\\]|\\\\.)*)'";
	$files = array_merge(glob("$root/js/*.js"), glob("$root/templates/*.php"));
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$root/lib", FilesystemIterator::SKIP_DOTS)) as $file) {
		if (str_ends_with($file->getFilename(), '.php')) {
			$files[] = $file->getPathname();
		}
	}
	foreach ($files as $file) {
		$code = file_get_contents($file);
		// plurals first: n('singular', 'plural', ...)
		if (preg_match_all("/\\bn\\(\\s*$sq\\s*,\\s*$sq/", $code, $m, PREG_SET_ORDER)) {
			foreach ($m as $match) {
				$strings['_' . $unquote($match[1], "'") . '_::_' . $unquote($match[2], "'") . '_'] = true;
			}
		}
		if (preg_match_all("/(?<![\\w>$])t\\(\\s*$sq|->t\\(\\s*$sq/", $code, $m, PREG_SET_ORDER)) {
			foreach ($m as $match) {
				$strings[$unquote($match[1] !== '' ? $match[1] : $match[2], "'")] = true;
			}
		}
	}
	require_once "$root/lib/Analysis/ReasonCatalog.php";
	foreach (OCA\ZerkMailShield\Analysis\ReasonCatalog::TEXTS as $text) {
		$strings[$text] = true;
	}
	unset($strings['']);
	ksort($strings);
	return array_keys($strings);
}

$action = $argv[1] ?? 'check';
$missing = 0;
$sources = sourceStrings($root);
foreach (glob("$root/l10n/*.json") as $jsonFile) {
	$data = json_decode(file_get_contents($jsonFile), true, flags: JSON_THROW_ON_ERROR);
	if ($action === 'build') {
		$js = sprintf("OC.L10N.register(\n    \"%s\",\n    %s,\n    \"%s\");\n", APP,
			json_encode($data['translations'], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
			$data['pluralForm']);
		file_put_contents(substr($jsonFile, 0, -5) . '.js', $js);
		echo 'built ', basename($jsonFile, '.json'), ".js\n";
		continue;
	}
	foreach ($sources as $string) {
		if (!array_key_exists($string, $data['translations'])) {
			echo basename($jsonFile), ': missing ', json_encode($string, JSON_UNESCAPED_UNICODE), "\n";
			$missing++;
		}
	}
	foreach (array_keys($data['translations']) as $key) {
		if (!in_array($key, $sources, true)) {
			echo basename($jsonFile), ': unused ', json_encode($key, JSON_UNESCAPED_UNICODE), "\n";
		}
	}
}
if ($action === 'dump') {
	echo json_encode($sources, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), "\n";
}
exit($missing > 0 ? 1 : 0);
