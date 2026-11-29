<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Http\Backup\ImportConfigurationForm;
use FreeSense\Http\FormError;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function importFormCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function importFormRefused(Closure $call, int $status): void {
	try {
		$call();
	} catch (FormError $error) {
		importFormCheck($error->status === $status, "Expected status $status, got $error->status: " . $error->getMessage());
		return;
	}
	throw new RuntimeException("Expected a refusal with status $status.");
}

$dir = sys_get_temp_dir() . '/fs-importform-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>before</hostname></system></freesense>');
	$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
	// The caller is a real API key of the configuration being replaced.
	$secret = str_repeat('k', 43);
	$caller = static function (string $priv, string $scopes = '') use ($store, $secret): Closure {
		$id = bin2hex(random_bytes(6));
		$store->save(str_replace('<hostname>before</hostname>', "<hostname>before</hostname><user><name>op</name><uid>2000</uid>$priv</user>",
			'<freesense format="2.0"><system><hostname>before</hostname></system><restapi><enable/><apitoken><id>' . $id . '</id><username>op</username><hash>'
			. hash('sha256', $secret) . "</hash>" . ($scopes === '' ? '' : "<scopes>$scopes</scopes>") . '</apitoken></restapi></freesense>'));
		return static fn(DOMDocument $document) => ApiIdentity::authenticate($document, "Bearer fsk_{$id}_$secret", time());
	};

	// The two delegated pages an operator could escalate with are refused, for the check and the import.
	$delegated = $caller('<priv>page-diagnostics-configurationhistory</priv><priv>page-system-usermanager</priv><priv>page-system-restapi-keys</priv>');
	importFormCheck($delegated($store->document()) !== null, 'The delegated key works.');
	foreach (['the delegated operator' => $delegated, 'a scope-limited administrator key' => $caller('<priv>page-all</priv>', 'config:write users:write')] as $label => $who) {
		foreach ([ImportConfigurationForm::Check, ImportConfigurationForm::Apply] as $form) {
			$before = $store->read();
			importFormRefused(static fn() => $form->run($store, $full, ['digest' => hash('sha256', $full), 'revision' => str_repeat('0', 64),
				'without_unsupported' => true], $who), 403);
			importFormCheck($store->read() === $before, "Nothing changes for $label.");
		}
	}
	$allow = $caller('<priv>page-all</priv>');
	$check = static fn(string $xml): array => ImportConfigurationForm::Check->run($store, $xml, [], $allow);
	$apply = static fn(string $xml, array $report, bool $without): array => ImportConfigurationForm::Apply->run($store, $xml,
		['digest' => $report['digest'], 'revision' => $report['revision'], 'without_unsupported' => $without], $allow);

	importFormCheck(ImportConfigurationForm::Check->permission() === ApiPermission::RestoreConfigurationHistory
		&& ImportConfigurationForm::Apply->permission() === ApiPermission::RestoreConfigurationHistory, 'The restore privilege.');
	$blocked = str_replace('<log></log>', '<mystery>1</mystery>', $full);
	$report = $check($blocked);
	importFormCheck(!$report['canImport'] && $report['required'] !== [], 'A block rule cannot be left out.');
	importFormRefused(static fn() => $apply($blocked, $report, true), 422);

	$partial = str_replace('<tracker>0100000101</tracker>', '<mystery>1</mystery>', $full);
	$report = $check($partial);
	importFormCheck($report['canImport'] && $report['needsContinue'] && count($report['unsupported']) === 1, 'One setting is left out.');
	importFormRefused(static fn() => $apply($partial, $report, false), 422);
	importFormRefused(static fn() => $apply($full, $report, true), 422);
	importFormCheck(str_contains($store->document()->saveXML(), 'before') && !ImportedConfiguration::rebuildRequested($dir), 'Nothing changed yet.');
	$unmanned = preg_replace('~<bcrypt-hash>.*?</bcrypt-hash>|<sha512-hash>.*?</sha512-hash>~s', '', $full);
	importFormRefused(static fn() => $apply($unmanned, $check($unmanned), true), 422);
	importFormRefused(static fn() => $check('<pfsense><version>1</version></pfsense'), 422);

	// A change between the check and the import is refused.
	$store->save(str_replace('<hostname>before</hostname>', '<hostname>changed</hostname>', $store->read()));
	importFormRefused(static fn() => $apply($partial, $report, true), 409);
	$report = $check($partial);
	$apply($partial, $report, true);
	importFormCheck(!str_contains($store->document()->saveXML(), 'changed') && ImportedConfiguration::rebuildRequested($dir)
		&& file_get_contents("$dir/" . ImportedConfiguration::ORIGINAL) === $partial
		&& is_file("$dir/" . ImportedConfiguration::REPORT), 'Imported, with the original and the report kept.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
echo "The WebUI import checks first, needs an explicit continue, never drops a required setting and keeps the original.\n";
