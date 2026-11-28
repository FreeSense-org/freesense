<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Activation\FsFilterSyntax;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

if (PHP_OS !== 'FreeBSD' || !is_executable('/sbin/pfctl')) {
	throw new RuntimeException('The native FreeBSD PF parser is required.');
}
$device = null;
foreach ((new SnapshotCollector())->collect()->devices as $name => $interface) {
	if (InterfaceBinding::validDevice($name) && !in_array('LOOPBACK', $interface['flags'], true)) {
		$device = $name;
		break;
	}
}
if ($device === null) {
	throw new RuntimeException('No eligible local interface is available for the PF parser check.');
}

$preview = new PolicyPreview();
$rules = [
	['action' => 'block', 'source' => '192.0.2.17', 'destination' => 'any'],
	['action' => 'pass', 'source' => '192.0.2.0/24', 'destination' => '198.51.100.0/24'],
	['action' => 'block', 'source' => 'any', 'destination' => '198.51.100.8'],
];
$cases = [
	['default deny', $preview->render([], $device), true],
	['ordered overlapping rules', $preview->render($rules, $device), true],
	['incomplete interface clause', "pass in on\n", false],
];
$parser = new FsFilterSyntax();
foreach ($cases as [$label, $text, $shouldParse]) {
	$diagnostic = $parser->diagnostic($text);
	if (($diagnostic === null) !== $shouldParse) {
		throw new RuntimeException("Unexpected PF parser result for $label. " . ($diagnostic ?? 'Accepted invalid candidate.'));
	}
}
$directory = sys_get_temp_dir() . '/freesense-pf-check-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$config = new ConfigurationStore($directory);
	$config->save('<freesense format="2.0"><interfaces><lan><enable/><if>' . $device . '</if></lan></interfaces></freesense>');
	$store = new StoredPolicy($config);
	$stored = $store->replace($store->read()['revision'], array_map(static fn(array $rule): array => ['enabled' => true] + $rule, $rules));
	$original = $config->read();
	putenv('FREESENSE_CONFIG_DIR=' . $directory);
	$result = CommandOutput::read([PHP_BINARY, dirname(__DIR__, 2) . '/src/usr/local/sbin/freesense-firewall', 'check']);
	// The saved policy also carries the automatic host rules (HostDefaults) and, with sshguard installed, the two login
	// protection blocks; without them it is exactly the preview render.
	$saved = \FreeSense\Firewall\Activation\SavedCandidate::fromDocument($config->document())->text;
	$withoutGuard = implode("\n", array_filter(explode("\n", $saved), static fn(string $line): bool => !str_contains($line, '<sshguard>')
		&& preg_match('/label "fs:(?:linklocal4|port0|bogons|antispoof|staticroutes|self-out|self-route)"/', $line) !== 1));
	if ($withoutGuard !== $preview->render($rules, $device)) {
		throw new RuntimeException('The saved policy differs from the preview render beyond the login protection rules.');
	}
	$expected = ['revision' => $stored['revision'], 'nat_revision' => OutboundNat::revision('disabled'),
		'candidate_sha256' => hash('sha256', $saved), 'syntax' => 'ok'];
	if ($result->exitCode !== 0 || json_decode($result->stdout, true) !== $expected || $original !== $config->read()) {
		throw new RuntimeException('Native CLI failed to verify the saved revision and candidate.');
	}
} finally {
	foreach (array_diff(scandir($directory), ['.', '..']) as $name) {
		unlink($directory . '/' . $name);
	}
	rmdir($directory);
}
echo "Native FreeBSD PF parser and saved revision checks passed, including the negative control.\n";
