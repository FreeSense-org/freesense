<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

// The System > Advanced and High Availability options that change the compiled policy, checked by the native FreeBSD PF parser:
// pf host ID, the IPv6 block when IPv6 is not allowed, floating state policy, reply-to removal and NAT reflection settings.
// Parse only (pfctl -n through `freesense-firewall check`); nothing is loaded into the running firewall.

use FreeSense\Config\ConfigurationStore;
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

$cli = dirname(__DIR__, 2) . '/src/usr/local/sbin/freesense-firewall';
$run = static function (string $directory, string $verb) use ($cli): CommandOutput {
	putenv('FREESENSE_CONFIG_DIR=' . $directory);
	return CommandOutput::read([PHP_BINARY, $cli, $verb]);
};
$cases = [
	'pf host ID' => ['<hasync><pfhostid>ff01</pfhostid></hasync>', '', ['set hostid 0x']],
	'IPv6 not allowed' => ['', '<noipv6allow/>', ['inet6 all']],
	'floating state policy and no reply-to' => ['', '<statepolicy>floating</statepolicy><disablereplyto/>', []],
	'NAT reflection and MSS settings' => ['', '<natreflection>purenat</natreflection><enablebinatreflection/><enablenatreflectionhelper/>'
		. '<maxmss_enable/><maxmss>1400</maxmss><vpn_scrubnodf/><vpn_fragment_reassemble/>', []],
];
foreach ($cases as $label => [$outside, $system, $wanted]) {
	$directory = sys_get_temp_dir() . '/freesense-pf-options-' . bin2hex(random_bytes(8));
	mkdir($directory, 0700);
	try {
		(new ConfigurationStore($directory))->save('<freesense format="2.0"><system>' . $system . '</system><interfaces><lan><enable/><if>'
			. $device . '</if></lan></interfaces>' . $outside . '</freesense>');
		$preview = $run($directory, 'preview-saved');
		if ($preview->exitCode !== 0) {
			throw new RuntimeException("Could not compile the policy for $label.");
		}
		foreach ($wanted as $text) {
			if (!str_contains($preview->stdout, $text)) {
				throw new RuntimeException("The compiled policy for $label lacks '$text'.");
			}
		}
		$check = $run($directory, 'check');
		$result = json_decode($check->stdout, true);
		if ($check->exitCode !== 0 || !is_array($result) || ($result['syntax'] ?? null) !== 'ok') {
			throw new RuntimeException("The native PF parser rejected the policy for $label: " . trim($check->stdout));
		}
	} finally {
		foreach (array_diff(scandir($directory), ['.', '..']) as $name) {
			unlink($directory . '/' . $name);
		}
		rmdir($directory);
	}
}
echo 'Native PF parser accepted the System option policies: ' . implode(', ', array_keys($cases)) . ".\n";
