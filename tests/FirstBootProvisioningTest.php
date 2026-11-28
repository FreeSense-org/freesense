<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\{ConfigurationStore, FirstBootProvisioning};
use FreeSense\Fleet\FactorySeed;
use FreeSense\Network\Diagnostics\SnapshotCollector;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
function ensureProvision(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function rejectedProvision(Closure $call): void {
	try {
		$call();
	} catch (RuntimeException) {
		return;
	}
	throw new LogicException('Expected provisioning refusal');
}
function privateInput(string $path, string $bytes): void {
	file_put_contents($path, $bytes);
	chmod($path, 0600);
}
$root = rtrim(sys_get_temp_dir(), '/') . '/freesense-provision-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
$base = ['version' => 1, 'link' => 'https://example.invalid/fleet/join#' . bin2hex(random_bytes(6)) . '.'
	. str_repeat('a', 43) . '.' . bin2hex(random_bytes(32)) . '.t'];
$sealed = [];
foreach (['salt'=>16, 'nonce'=>12, 'tag'=>16, 'data'=>19] as $field=>$len) {
	$sealed[$field] = base64_encode(random_bytes($len));
}
$data = str_repeat('2',19);
$key = $data . '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[ord(hash('sha256',$data,true)[0]) >> 3];
$cases = [
	'attended' => ['mode'=>'attended','tailscale'=>['sealed'=>$sealed]],
	'pin' => ['mode'=>'pin','sealed_key'=>$sealed],
	'unattended' => ['mode'=>'unattended','key'=>$key],
];
try {
	foreach ($cases as $mode => $fields) {
		$json = json_encode($base + $fields, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . "\n";
		ensureProvision(FactorySeed::parse($json, time())->mode === $mode, 'valid Factory mode');
	}
	foreach ([['mode'=>'attended','key'=>$key], ['mode'=>'pin'], ['mode'=>'unattended','key'=>'bad'],
		['mode'=>'attended','expires'=>100], ['mode'=>'attended','tailscale'=>['key'=>'bad']]] as $fields) {
		rejectedProvision(fn()=>FactorySeed::parse(json_encode($base + $fields), time()));
	}
	$edge = array_replace($base + $cases['unattended'], ['link' => ' ' . $base['link'] . ' ',
		'expires' => 1200, 'tailscale' => ['sealed' => $sealed]]);
	ensureProvision(FactorySeed::parse(json_encode($edge), 1200)->mode === 'unattended', 'expiry second, surrounding link whitespace and sealed Tailscale handoff');
	rejectedProvision(fn()=>FactorySeed::parse(json_encode($edge), 1201));
	$collector = IfconfigFixture::collector(static fn(): string => "em0: flags=1<UP> mtu 1500\n");
	if (fileowner($root) !== 0 || filegroup($root) !== 0) {
		$dir = "$root/freesense";
		mkdir("$dir/provision-pending", 0700, true);
		privateInput("$dir/provision-pending/lan", 'em0');
		$store = new ConfigurationStore($dir);
		$store->initialize();
		$job = new FirstBootProvisioning($dir, $store, $collector);
		rejectedProvision($job->consume(...));
		ensureProvision($store->read() === ConfigurationStore::INITIAL_XML && !file_exists("$dir/provision-complete"),
			'untrusted handoff owner must fail before a configuration change');
		echo "Factory formats and unprivileged-owner refusal passed. Root-owned handoffs run on the appliance.\n";
		return;
	}
	foreach (['lan-only','seed-only','both','resume-linked','wrong-device','symlink','collision','custom','mode'] as $scenario) {
		$dir = "$root/$scenario/freesense";
		mkdir($dir, 0700, true);
		$pending = "$dir/provision-pending";
		mkdir($pending,0700);
		$store = new ConfigurationStore($dir);
		$store->initialize();
		$job = new FirstBootProvisioning($dir, $store, $collector);
		$target = dirname($dir) . '/fleet/seed.json';
		if ($scenario !== 'seed-only') {
			privateInput("$pending/lan", $scenario === 'wrong-device' ? 'absent0' : 'em0');
		}
		if ($scenario !== 'lan-only') {
			privateInput("$pending/fleet_seed", $json);
		}
		if ($scenario === 'symlink') {
			unlink("$pending/lan");
			symlink("$dir/config.xml", "$pending/lan");
		}
		if ($scenario === 'mode') {
			chmod("$pending/fleet_seed", 0644);
		}
		if ($scenario === 'collision' || $scenario === 'resume-linked') {
			mkdir(dirname($target),0700);
			if ($scenario === 'collision') {
				privateInput($target, 'owned');
			} else {
				rename($pending, "$dir/provision-applying");
				link("$dir/provision-applying/fleet_seed", $target);
			}
		}
		if ($scenario === 'custom') {
			$store->save('<freesense format="2.0"><system/></freesense>');
		}
		$before = $store->read();
		if (in_array($scenario, ['wrong-device','symlink','collision','custom','mode'], true)) {
			rejectedProvision($job->consume(...));
			ensureProvision($store->read() === $before && !file_exists("$dir/provision-complete")
				&& ($scenario === 'collision' ? file_get_contents($target) === 'owned' : !file_exists($target)), 'no change on refusal');
			continue;
		}
		$job->consume();
		$job->consume();
		$metadata = json_decode(file_get_contents("$dir/provision-complete"), true);
		ensureProvision($metadata === ['lan_applied'=>$scenario !== 'seed-only', 'fleet_pending'=>$scenario !== 'lan-only'],
			'minimal secret-free receipt');
		ensureProvision(!file_exists("$dir/provision-applying") && !file_exists($pending), 'consumed handoff removed');
		if ($scenario !== 'seed-only') {
			ensureProvision((new DOMXPath($store->document()))->evaluate('string(/freesense/interfaces/lan/if)') === 'em0', 'LAN assignment');
		}
		if ($scenario !== 'lan-only') {
			ensureProvision($json === file_get_contents($target) && (fileperms($target)&07777)===0600
				&& stat($target)['nlink']===1 && !str_contains($store->read(), $base['link']), 'private byte-exact pending seed');
			ensureProvision(FirstBootProvisioning::status($dir) === 'Fleet seed pending: unattended', 'public status contains only actual pending mode');
		}
	}
} finally {
	$tree = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($tree as $file) {
		if ($file->isDir() && !$file->isLink()) {
			rmdir($file->getPathname());
		} else {
			unlink($file->getPathname());
		}
	}
	rmdir($root);
}
echo "First-boot LAN and Fleet handoff, refusals and retry checks passed.\n";
