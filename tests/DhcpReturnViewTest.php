<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRouter;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkReturnView(bool $value, string $message): void {
	if (!$value) {
		throw new RuntimeException($message);
	}
}

$dir = sys_get_temp_dir() . '/fs-return-view-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$key = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$request = ['REMOTE_ADDR'=>'127.0.0.1','HTTP_HOST'=>'127.0.0.1','SERVER_PORT'=>80,'REQUEST_METHOD'=>'GET',
	'REQUEST_URI'=>'/api/v1/firewall/rules','HTTP_AUTHORIZATION'=>'Bearer fsk_012345abcdef_' . $key];
$wan = '<wan><if>em1</if><enable/><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>';
$xml = '<freesense format="2.0"><interfaces><lan><if>em0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. $wan . '</interfaces><system><user><name>operator</name><priv>page-system-restapi-keys</priv>'
	. '<priv>api-firewall-rules-wan-read</priv></user></system><restapi><enable/><apitoken>'
	. '<id>012345abcdef</id><hash>' . hash('sha256', $key) . '</hash><username>operator</username>'
	. '<scopes>firewall.rules:read</scopes></apitoken></restapi></freesense>';
$sample = ['phase'=>'open','reason'=>'verified','gateway'=>'198.51.100.200','expires'=>1800000001];
$reads = $native = 0;
$between = null;
$reader = static function (ConfigurationStore $store, callable $authorize) use (&$reads, &$native, &$sample, &$between): ?array {
	++$reads;
	if ($between !== null) {
		$store->save($between);
	}
	return $store->withLockedDocument(static function (DOMDocument $doc) use ($authorize, &$native, &$sample): ?array {
		$authorize($doc);
		++$native;
		if ($sample instanceof Throwable) {
			throw $sample;
		}
		return $sample;
	});
};
$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $dir, '', '', 0, dhcpReturnReader: $reader);
$get = static function (array $server) use ($router): array {
	try {
		return $router->dispatch($server)->packet();
	} catch (FormError $error) {
		return $error->response()->packet();
	}
};
try {
	$store->initialize();
	$store->save($xml);
	$sample += ['raw_lease'=>'private test marker','other_rule'=>'another role'];
	$data = $get($request)['body']['data'];
	checkReturnView($data['rules'] === [] && $data['dhcp_return'] === ['source'=>'dhcp','phase'=>'open','gateway'=>'198.51.100.200',
		'expires'=>1800000001,'reason'=>'verified'], 'Approved WAN return survives a removed draft and leaks no other fields.');
	foreach (['withdrawn','pending'] as $phase) {
		$sample = ['phase'=>$phase,'reason'=>$phase === 'withdrawn' ? 'lease_unavailable' : 'transition_pending'];
		$status = $get($request)['body']['data']['dhcp_return'];
		checkReturnView($status['phase'] === $phase && $status['gateway'] === null && $status['expires'] === null, 'Unverified gateway exposed.');
	}
	$sample = ['phase'=>'open','reason'=>'lease_unavailable','gateway'=>null,'expires'=>null];
	$observing = $get($request)['body']['data']['dhcp_return'];
	checkReturnView($observing['phase'] === 'open' && $observing['gateway'] === null, 'Lease loss incorrectly hid the still-open native rules.');
	$sample = ['phase'=>'pending','reason'=>'private message from kernel','gateway'=>null];
	checkReturnView($get($request)['body']['data']['dhcp_return']['reason'] === null, 'Unexpected native diagnostics escaped.');
	foreach ([new RuntimeException('private runtime failure'), new JsonException('private invalid journal'),
		['phase'=>'open','gateway'=>'invalid','expires'=>1800000001],
		['phase'=>'open','gateway'=>'198.51.100.1','expires'=>null]] as $sample) {
		$status = $get($request)['body']['data']['dhcp_return'];
		checkReturnView($status === ['source'=>'dhcp','phase'=>'unavailable','gateway'=>null,'expires'=>null,'reason'=>null], 'Unverified output presented as open.');
	}
	$sample = null;
	checkReturnView(!isset($get($request)['body']['data']['dhcp_return']), 'Unapproved empty configuration displayed a confirmed route.');
	$before = $reads;
	foreach ([str_replace('rules-wan-read', 'rules-lan-read', $xml),
		str_replace($wan, '<wan><if>em1</if><enable/><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.2</upstream4></wan>', $xml)] as $hidden) {
		$store->save($hidden);
		$result = $get($request);
		checkReturnView($result['status'] === 200 && !isset($result['body']['data']['dhcp_return']), 'Other role or static WAN read disclosed DHCP details.');
	}
	$store->save($xml);
	$without = $request;
	unset($without['HTTP_AUTHORIZATION']);
	checkReturnView($get($without)['status'] === 401, 'Anonymous rules request accepted.');
	$forms = $request;
	$forms['REQUEST_URI'] = '/api/v1/forms';
	checkReturnView($get($forms)['status'] === 200 && $reads === $before, 'Static, unrelated or descriptor read inspected native policy.');
	$between = str_replace('rules-wan-read', 'rules-opt1-read', $xml);
	$inspected = $native;
	checkReturnView($get($request)['status'] === 403 && $native === $inspected, 'Revoked WAN grant reached the locked native read.');
} finally {
	foreach (new DirectoryIterator($dir) as $entry) {
		if ($entry->isFile()) {
			unlink($entry->getPathname());
		}
	}
	rmdir($dir);
}
echo "WAN DHCP effective phase, disclosure, locked reauthorization and conditional status reads passed.\n";
