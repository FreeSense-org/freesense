<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\ConsoleEnrollment;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}
function refuses(Closure $operation, string $reason): void {
	try {
		$operation();
	} catch (InvalidArgumentException|DomainException) {
		return;
	}
	throw new RuntimeException($reason);
}
function credential(): array {
	$id = bin2hex(random_bytes(6));
	$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	return [$id, hash('sha256', $secret), "Bearer fsk_{$id}_$secret"];
}

$dir = sys_get_temp_dir() . '/fs-console-key-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$store->initialize();
$now = time();
$keys = new ConsoleEnrollment($store, static fn(): int => $now);
[$id, $hash, $header] = credential();
[$id2, $hash2, $header2] = credential();
[$foreign, $foreignHash, $foreignHeader] = credential();
$fp = hash('sha256', 'synthetic public certificate');
$lan = '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';
$owner = '<user><name>prior</name><scope>user</scope><priv>page-system-restapi-keys</priv><priv>page-status-interfaces</priv></user>';
$token = "<apitoken><id>$foreign</id><username>prior</username><hash>$foreignHash</hash><scopes>status:read</scopes></apitoken>";
$xml = '<freesense format="2.0"><interfaces>' . $lan . '</interfaces><system>' . $owner . '</system><restapi><enable/>'
	. $token . '</restapi><note>keep this configuration</note></freesense>';
$store->save($xml);
$proposal = static fn(string $client = '192.0.2.128/25', int $port = 8443): LanManagement =>
	LanManagement::propose($store->document(), $client, $port, $id, $fp, $now + 600);
try {
	foreach (['192.0.2.129/25', '192.0.0.0/16', '192.0.3.10', '192.0.2.0', '192.0.2.255', '192.0.2.1',
		'224.0.0.1', '::1', '127.0.0.1', 'host.test'] as $client) {
		refuses(fn() => $proposal($client), 'Invalid client accepted');
	}
	foreach ([0, 65536] as $port) {
		refuses(fn() => $proposal('192.0.2.100', $port), 'Invalid port accepted');
	}
	foreach (['192.0.2.5', '192.0.2.5/32', '192.0.2.0/24'] as $client) {
		$p = $proposal($client);
		check($p->allowsClient('192.0.2.5') && !$p->allowsClient('192.0.2.1') && !$p->allowsClient('192.0.2.0'), 'Host boundary');
	}
	$endpoint = $proposal();
	check($endpoint->allowsClient('192.0.2.129') && $endpoint->allowsClient('192.0.2.254')
		&& !$endpoint->allowsClient('192.0.2.127') && !$endpoint->allowsClient('192.0.2.255')
		&& !$endpoint->allowsClient('::ffff:192.0.2.129'), 'Limited source CIDR');
	refuses(fn() => $keys->enroll($endpoint->withKey($foreign, $now + 20), $hash), 'Existing ID overwritten');
	refuses(fn() => $keys->enroll($endpoint, $foreignHash), 'Existing verifier reused');
	refuses(fn() => $keys->enroll($endpoint, $header), 'A bearer was accepted as public console data');
	refuses(fn() => $keys->enroll($endpoint->withKey($id2, $now), $hash2), 'Expired key accepted');
	check($store->read() === $xml, 'Failed enrollment wrote configuration');
	$keys->enroll($endpoint, $hash);
	$enrolled = $store->read();
	check($endpoint->sameApproval(LanManagement::fromDocument($store->document())) && !str_contains($enrolled, substr($header, -43)),
		'Public approval failed round trip or stored a secret');
	$identity = $endpoint->authenticate($store->document(), $header, $now);
	check($identity !== null && $identity->allows(ApiPermission::Interfaces), 'New key lacks status access');
	foreach (ApiPermission::cases() as $permission) {
		check($permission === ApiPermission::Interfaces || !$identity->allows($permission), 'Unexpected extra API permission');
	}
	check(!$identity->allowsPackage('mdns', 'page-services-mdns', true), 'Package write granted');
	check(ApiIdentity::authenticate($store->document(), $foreignHeader, $now) !== null
		&& $endpoint->authenticate($store->document(), $foreignHeader, $now) === null, 'Foreign token admitted');
	check($endpoint->authenticate($store->document(), $header, $now + 600) === null, 'Expired pairing accepted');
	foreach (['readonly', 'owner', 'scopes'] as $change) {
		$changed = $store->document();
		$path = new DOMXPath($changed);
		if ($change === 'owner') {
			$path->query('/freesense/system/user[managed]')->item(0)->appendChild($changed->createElement('uid', '0'));
		} else {
			$field = $path->query('/freesense/restapi/apitoken[managed]/' . $change)->item(0);
			if ($change === 'scopes') {
				$field->textContent = '*';
			} else {
				$field->remove();
			}
		}
		check($endpoint->authenticate($changed, $header, $now) === null, 'Modified credential accepted');
	}
	refuses(fn() => $keys->enroll($endpoint, $hash), 'Double enrollment accepted');
	$next = $keys->rotate($endpoint, $id2, $hash2, $now + 1200);
	refuses(fn() => $keys->revoke($endpoint), 'Stale consent removed a rotated key');
	check($next->authenticate($store->document(), $header, $now) === null
		&& $endpoint->authenticate($store->document(), $header, $now) === null
		&& $next->authenticate($store->document(), $header2, $now) !== null, 'Rotation did not replace credential immediately');
	$store->save(str_replace('<if>em1</if>', '<if>em2</if>', $store->read()));
	check($next->authenticate($store->document(), $header2, $now) === null, 'Changed LAN retained access');
	refuses(fn() => $next->requireBinding($store->document()), 'Changed LAN retained binding');
	$keys->revoke($next);
	check(LanManagement::fromDocument($store->document()) === null && !str_contains($store->read(), 'freesense-console-status')
		&& str_contains($store->read(), $owner) && str_contains($store->read(), $token)
		&& str_contains($store->read(), '<enable/>') && str_contains($store->read(), 'keep this configuration'), 'Revoke damaged unrelated records');
	$store->save(str_replace('<restapi><enable/>', '<restapi>', $xml));
	$keys->enroll($proposal(), $hash);
	$keys->revoke($proposal());
	check(!(new DOMXPath($store->document()))->evaluate('boolean(/freesense/restapi/enable)'), 'Temporary API enablement survived revoke');
	foreach (['<ipaddr>dhcp</ipaddr>', '<ipaddr>192.0.2.1</ipaddr><gateway>routed</gateway>'] as $replacement) {
		$store->save(str_replace('<ipaddr>192.0.2.1</ipaddr>', $replacement, $xml));
		refuses(fn() => $proposal(), 'Non-internal-static LAN accepted');
	}
} finally {
	foreach (glob("$dir/*") as $path) {
		unlink($path);
	}
	rmdir($dir);
}
echo "LAN management enrollment, boundaries, rotation, revocation and existing owners passed.\n";
