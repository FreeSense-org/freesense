<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Live statistics on the normal WebUI: the ticket and the stream use the API credential and its interface read grant. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\LanManagementRead;
use FreeSense\Live\LanLiveSessions;
use FreeSense\Live\WebUiLiveEndpoint;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function liveCheck(bool $ok, string $reason): void {
	if (!$ok) throw new RuntimeException($reason);
}

$dir = sys_get_temp_dir() . '/fs-webui-live-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$id = bin2hex(random_bytes(6));
	$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	$hash = hash('sha256', $secret);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<system><user><name>admin</name><uid>0</uid><scope>system</scope><bcrypt-hash>$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234</bcrypt-hash>'
		. '</user><user><name>viewer</name><uid>2001</uid><scope>user</scope><priv>page-system-restapi-keys</priv><priv>page-status-interfaces</priv></user><group><name>admins</name><gid>1999</gid><member>0</member></group></system>'
		. "<restapi><enable/><apitoken><id>$id</id><hash>$hash</hash><username>viewer</username><descr>live</descr></apitoken></restapi>"
		. '<lan_webui><mode>enabled</mode></lan_webui></freesense>');
	$endpoint = WebUiLiveEndpoint::fromDocument($store->document());
	liveCheck($endpoint !== null && $endpoint->liveListener() === ['192.0.2.1', 443], 'The enabled WebUI is a live listener.');
	// The packet filter decides which networks reach the listener, as for the pages (1.2).
liveCheck($endpoint->allowsClient('192.0.2.30') && $endpoint->allowsClient('198.51.100.7') && !$endpoint->allowsClient('192.0.2.1')
	&& !$endpoint->allowsClient('127.0.0.1'), 'Any client the firewall passes, never the appliance itself.');
	$permit = static function (callable $operation) use ($store): mixed {
		$doc = $store->document();
		return $operation($doc, WebUiLiveEndpoint::fromDocument($doc) ?? throw new DomainException('Off.'), null);
	};
	$epoch = hash('sha256', 'worker');
	$live = new LanLiveSessions($permit, static fn(): string => $epoch, static fn(): array => [['name' => 'lan']]);
	$reader = new LanManagementRead($store, live: $live);
	$fields = static fn(string $key, string $peer = '192.0.2.30'): array => LanManagementRead::parameters(['HTTPS' => 'on', 'SERVER_ADDR' => '192.0.2.1', 'SERVER_PORT' => '443',
		'REMOTE_ADDR' => $peer, 'HTTP_HOST' => '192.0.2.1', 'HTTP_ORIGIN' => 'https://192.0.2.1', 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/v1/status/live-ticket',
		'HTTP_AUTHORIZATION' => 'Bearer ' . $key, 'HTTP_X_FREESENSE_COMMAND' => 'liveTicket', 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => '2'], '{}');
	$ticket = static fn(string $key, string $peer = '192.0.2.30') => LanManagementRead::dispatch($fields($key, $peer), null, $reader->read(...));
	$issued = $ticket("fsk_{$id}_$secret");
	liveCheck($issued->packet()['status'] === 200, 'The WebUI credential did not get a ticket: ' . $issued->packet()['status'] . ' ' . json_encode($issued->packet()));
	$body = $issued->packet();
	preg_match('/"ticket":"([A-Za-z0-9_-]{43})"/', is_string($body['body'] ?? null) ? $body['body'] : json_encode($body, JSON_UNESCAPED_SLASHES), $found);
	liveCheck(isset($found[1]), 'No ticket in the response: ' . json_encode($body));
	$handle = $live->control(['op' => 'redeem', 'ticket' => $found[1], 'peer' => '192.0.2.30', 'origin' => 'https://192.0.2.1'])['handle'];
	liveCheck(is_string($handle), 'The ticket was not redeemed.');
	$poll = static fn(): array => $live->control(['op' => 'sample', 'handles' => [$handle], 'ready' => [$handle], 'types' => ['interfaces']]);
	liveCheck($poll()['samples'] === ['interfaces' => [['name' => 'lan']]], 'No interface sample on the WebUI stream.');
	liveCheck($ticket("fsk_{$id}_" . str_repeat('A', 43))->packet()['status'] === 401, 'A wrong secret got a ticket.');
	liveCheck($ticket("fsk_{$id}_$secret", '127.0.0.1')->packet()['status'] === 403, 'A loopback client got a ticket.');
	$store->editDocument(static function (DOMDocument $doc): void {
		$node = (new DOMXPath($doc))->query('/freesense/system/user/priv[.="page-status-interfaces"]')->item(0);
		$node->textContent = 'page-unrelated';
	});
	liveCheck($poll()['authorized'] === [] && $ticket("fsk_{$id}_$secret")->packet()['status'] === 401, 'A withdrawn interface grant kept the stream.');
	echo "WebUI live statistics: listener, ticket, stream sample, refusals and withdrawn grant passed.\n";
} finally {
	foreach (glob("$dir/{,.}*", GLOB_BRACE) ?: [] as $file) {
		if (is_file($file)) unlink($file);
	}
	@rmdir($dir);
}
