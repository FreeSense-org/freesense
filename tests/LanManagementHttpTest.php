<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ConsoleEnrollment;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\LanManagementRead;
use FreeSense\Http\ManagementReadChannel;
use FreeSense\Http\ManagementReadService;
use FreeSense\Live\LanLiveSessions;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;

$prefix = dirname(__DIR__) . '/src/usr/local';
require $prefix . '/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
$snapshot = IfconfigFixture::collector(static fn(array $arguments): string =>
	"em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.0.2.1/24\n\tstatus: active\n");
$live = static function (ConfigurationStore $store, string $temp): LanLiveSessions {
	return new LanLiveSessions(static function (Closure $read) use ($store): mixed {
		$doc = $store->document();
		return $read($doc, LanManagement::fromDocument($doc));
	}, static function () use ($temp): ?string {
		clearstatcache(true, $temp . '/online');
		return file_exists($temp . '/online') ? str_repeat('1', 64) : null;
	}, static fn(DOMDocument $doc): array => []);
};
if (($argv[1] ?? '') === '--reader') {
	$store = new ConfigurationStore($argv[2] . '/conf');
	$reader = new LanManagementRead($store, $snapshot, $live($store, $argv[2]));
	(new ManagementReadService($argv[2] . '/run', 'daemon'))->run($reader->read(...));
}

function checkLanHttp(bool $valid, string $reason): void {
	if (!$valid) {
		throw new RuntimeException($reason);
	}
}

$temp = sys_get_temp_dir() . '/fs-lan-read-' . bin2hex(random_bytes(8));
mkdir($temp, 0700);
mkdir($temp . '/conf', 0700);
mkdir($temp . '/run', 0755);
chmod($temp . '/run', 0755);
$service = null;
try {
	$store = new ConfigurationStore($temp . '/conf');
	$store->initialize();
	$store->restore('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr>'
		. '<subnet>24</subnet></lan></interfaces></freesense>');
	$proposed = LanManagement::propose($store->document(), '192.0.2.30', 8443, bin2hex(random_bytes(6)), bin2hex(random_bytes(32)), time() + 3600);
	$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	$enroll = new ConsoleEnrollment($store);
	$enroll->enroll($proposed, hash('sha256', $secret));
	$reader = new LanManagementRead($store, $snapshot, $live($store, $temp));
	$fields = LanManagementRead::parameters(['HTTPS' => 'on', 'SERVER_ADDR' => '192.0.2.1', 'SERVER_PORT' => '8443',
		'REMOTE_ADDR' => '192.0.2.30', 'HTTP_HOST' => '192.0.2.1:8443', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/api/v1/session',
		'HTTP_AUTHORIZATION' => 'Bearer fsk_' . $proposed->keyId . '_' . $secret]);
	$protected = $reader->read(...);
	if (trim(CommandOutput::read(['/usr/bin/id', '-u'])->stdout) === '0') {
		$service = proc_open([PHP_BINARY, __FILE__, '--reader', $temp], [1 => ['file', '/dev/null', 'w'],
			2 => ['file', $temp . '/errors', 'w']], $pipes);
		for ($i = 0; $i < 100 && !file_exists($temp . '/run/read.sock'); ++$i) {
			clearstatcache();
			usleep(20000);
		}
		$socket = $temp . '/run/read.sock';
		$key = $temp . '/run/peer.key';
		checkLanHttp(file_exists($socket) && fileowner($socket) === 0 && (fileperms($socket) & 0777) === 0660
			&& (fileperms($key) & 0777) === 0400 && fileowner($key) === (int)CommandOutput::read(['/usr/bin/id','-u','daemon'])->stdout,
			'Unix reader did not publish the required socket and private key.');
		// Incomplete/oversized messages and an older proof must never obtain protected output.
		foreach (['partial', 'oversize', 'unsigned', 'replay'] as $invalid) {
			$conn = stream_socket_client('unix://' . $socket, timeout: 1);
			stream_set_timeout($conn, 1);
			$nonce = stream_get_contents($conn, 32);
			$body = json_encode($fields, JSON_THROW_ON_ERROR);
			$proof = hash_hmac('sha256', $nonce . $body, file_get_contents($key), true);
			$wire = match ($invalid) {
				'partial' => pack('N', 400) . 'x', 'oversize' => pack('N', 4097),
				'unsigned' => pack('N', strlen($body) + 32) . str_repeat('x', 32) . $body,
				'replay' => pack('N', strlen($body) + 32) . $previous . $body,
			};
			fwrite($conn, $wire);
			stream_socket_shutdown($conn, STREAM_SHUT_WR);
			checkLanHttp(stream_get_contents($conn) === '', 'Invalid Unix request returned a response.');
			fclose($conn);
			$previous = $proof;
		}
		$protected = (new ManagementReadChannel($temp . '/run'))->request(...);
	}
	$call = static fn(array $changed = []): array =>
		LanManagementRead::dispatch(array_replace($fields, $changed), $prefix, $protected)->packet();
	$session = $call();
	checkLanHttp($session['status'] === 200 && !$session['body']['data']['liveStatistics']
		&& array_keys(array_filter($session['body']['data']['permissions'])) === ['interfaces'], 'Invalid paired navigation.');
	$snapshot = $call(['REQUEST_URI' => '/api/v1/status/nics'])['body']['data'];
	checkLanHttp(array_column($snapshot, 'device') === ['em1']
		&& $call(['REQUEST_URI' => '/api/v1/status/nics/lan'])['body']['data']['name'] === 'lan'
		&& $call(['REQUEST_URI' => '/dashboard/interfaces?name=lan'])['type'] === 'text/html', 'Missing authenticated status.');
	foreach ([['REQUEST_URI', '/firewall', 403], ['REQUEST_URI', '/account/appearance', 403], ['REQUEST_URI', '/api/v1/me/preferences', 403],
		['REQUEST_URI','/system/rest-api/keys',403], ['REQUEST_URI','/system/rest-api/my-keys',403],
		['REQUEST_URI','/api/v1/system/rest-api/keys/recipients',403], ['REQUEST_URI','/api/v1/system/rest-api/keys',403], ['REQUEST_URI','/api/v1/system/rest-api/my-keys',403],
		['REQUEST_URI', '/account/security', 403], ['REQUEST_URI', '/api/v1/me/api-keys', 403], ['REQUEST_URI', '/api/v1/me/api-keys/revoke', 404],
		['REQUEST_URI', '/assets/shell/account-security.js', 403], ['REQUEST_URI', '/assets/shell/account-appearance.js', 403],
			['REQUEST_URI', '/api/v1/forms', 403], ['REQUEST_URI', '/api/v1/packages', 403],
		['REQUEST_URI', '/diagnostics/states', 403], ['REQUEST_URI', '/api/v1/diagnostics/states', 403], ['REQUEST_URI', '/assets/diagnostics/states.js', 403],
		['REQUEST_URI', '/status/logs/firewall', 403], ['REQUEST_URI', '/api/v1/logs/firewall', 403], ['REQUEST_URI', '/assets/status/filter-log.js', 403],
		['REQUEST_URI', '/assets/shared/diagnostic-filters.js', 403],
		['REQUEST_URI', '/assets/shared/settings-form.js?debug=yes', 400], ['REQUEST_URI', '/assets/shared/other-form.js', 404],
		['REQUEST_URI', '/api/v1/firewall/rules', 403], ['REQUEST_URI', '/api/v1/status/live-ticket', 405],
		['REQUEST_URI', '/api/v1/status/nics?if=wan&if=lan', 400], ['REQUEST_URI', '/' . str_repeat('x', 2048), 414],
		['REQUEST_METHOD', 'POST', 405], ['REQUEST_METHOD', 'PUT', 405], ['HTTP_ORIGIN', 'http://192.0.2.1:8443', 403],
		['HTTP_HOST', 'other.invalid', 403], ['HTTPS', '', 403], ['REMOTE_ADDR', '192.0.2.31', 403],
		['HTTP_AUTHORIZATION', '', 401], ['HTTP_AUTHORIZATION', str_repeat('x', 129), 401]] as [$name, $value, $status]) {
		checkLanHttp($call([$name => $value])['status'] === $status, 'Management boundary failed for ' . $name);
	}
	checkLanHttp($call(['REQUEST_URI'=>'/api/v1/me/api-keys/revoke','REQUEST_METHOD'=>'PUT'])['status']===405,'Paired transport admitted a personal-key write.');
	checkLanHttp($call(['REQUEST_URI'=>'/api/v1/system/rest-api/my-keys/create','REQUEST_METHOD'=>'PUT'])['status']===405,'Paired transport admitted credential issuance.');
	checkLanHttp($call(['REQUEST_URI'=>'/api/v1/system/rest-api/keys/create','REQUEST_METHOD'=>'PUT'])['status']===405,'Paired transport admitted administrative issuance.');
	$ticket = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/v1/status/live-ticket', 'HTTP_X_FREESENSE_COMMAND' => 'liveTicket',
		'HTTP_ORIGIN' => 'https://192.0.2.1:8443', 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => '2', 'entity64' => base64_encode('{}')];
	checkLanHttp($call($ticket)['status'] === 503, 'Offline stream worker issued a ticket.');
	touch($temp . '/online');
	checkLanHttp($call()['body']['data']['liveStatistics'] === true, 'Online stream worker was not advertised.');
	$grant = $call($ticket);
	checkLanHttp($grant['status'] === 200 && preg_match('/\A[A-Za-z0-9_-]{43}\z/', $grant['body']['data']['ticket'])
		&& $grant['body']['data']['url'] === 'wss://192.0.2.1:8443/ws/v1/status', 'Incorrect live endpoint or ticket.');
	foreach ([[['HTTP_ORIGIN' => ''], 403], [['HTTP_ORIGIN' => 'https://192.0.2.1'], 403],
		[['HTTP_X_FREESENSE_COMMAND' => 'other'], 400], [['CONTENT_TYPE' => 'text/plain'], 415],
		[['CONTENT_LENGTH' => '2', 'entity64' => base64_encode('[]')], 400], [['CONTENT_LENGTH' => '2', 'entity64' => base64_encode(' {')], 400],
		[['CONTENT_LENGTH' => '7', 'entity64' => base64_encode('{"x":1}')], 422], [['CONTENT_LENGTH' => '3'], 400],
		[['CONTENT_LENGTH' => '65'], 413], [['entity64' => base64_encode(str_repeat(' ', 65))], 413],
		[['REQUEST_URI' => '/api/v1/status/live-ticket?'], 400], [['REMOTE_ADDR' => '192.0.2.31'], 403],
		[['HTTP_AUTHORIZATION' => '', 'CONTENT_TYPE' => 'text/plain'], 401]] as [$bad, $expected]) {
		checkLanHttp($call(array_replace($ticket, $bad))['status'] === $expected, 'Invalid LAN ticket operation accepted.');
	}
	checkLanHttp($call(['HTTP_HOST' => '192.0.2.1:443', 'SERVER_PORT' => '443'])['status'] === 403
		&& $call(['HTTP_ORIGIN' => 'https://192.0.2.1:8443'])['status'] === 200
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/interfaces'])['status'] === 200
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/shell/app.js'])['type'] === 'text/javascript'
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/shell/navigation.js'])['type'] === 'text/javascript'
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/shared/language.js'])['type'] === 'text/javascript'
		&& $call(['REQUEST_URI' => '/assets/locales/de.js'])['status'] === 403
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/shell/appearance.css'])['type'] === 'text/css'
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/third-party/roboto/roboto-latin-400-normal.woff2'])['type'] === 'font/woff2'
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/third-party/fontawesome/css/all.min.css'])['type'] === 'text/css'
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/shared/icons.js'])['type'] === 'text/javascript'
		&& $call(['HTTP_AUTHORIZATION' => '', 'REQUEST_URI' => '/assets/shared/settings-form.js'])['type'] === 'text/javascript',
		'Endpoint or asset contract changed.');
	$direct = LanManagementRead::dispatch(array_replace($fields, ['REQUEST_URI' => '/assets/shell/app.js']), null, $reader->read(...));
	checkLanHttp($direct->packet()['status'] === 403, 'The root reader accepted an asset path.');
	foreach (['/overview' => 200, '/api/v1/forms' => 403] as $path => $expected) {
		$process = proc_open([PHP_BINARY, $prefix . '/libexec/freesense-management-cgi'], [1 => ['pipe', 'w']], $pipes,
			env_vars: array_replace($fields, ['REQUEST_URI' => $path, 'HTTP_AUTHORIZATION' => '',
				'HTTP_X_FORWARDED_HOST' => 'example.invalid']));
		$output = stream_get_contents($pipes[1]);
		fclose($pipes[1]);
		checkLanHttp(proc_close($process) === 0 && str_starts_with($output, 'Status: ' . $expected . ' ')
			&& str_contains($output, "\r\nCache-Control: no-store\r\n") && str_contains($output, "connect-src 'self' wss://192.0.2.1:8443;")
			&& str_contains($output, "\r\n\r\n") && !str_contains($output, 'ws://'), 'Incorrect CGI status or security headers.');
	}
	$newSecret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	$next = $enroll->rotate($proposed, bin2hex(random_bytes(6)), hash('sha256', $newSecret), time() + 3800);
	$new = ['HTTP_AUTHORIZATION' => 'Bearer fsk_' . $next->keyId . '_' . $newSecret];
	checkLanHttp($call()['status'] === 401 && $call($new)['status'] === 200, 'Pair rotation did not take effect.');
	$enroll->revoke($next);
	checkLanHttp($call($new)['status'] === 403, 'A revoked listener exposed a protected read.');
	$standard = LanManagement::propose($store->document(), '192.0.2.30', 443, bin2hex(random_bytes(6)), bin2hex(random_bytes(32)), time() + 3900);
	$enroll->enroll($standard, hash('sha256', $newSecret));
	$defaults = array_replace($ticket, ['SERVER_PORT' => '443', 'HTTP_HOST' => '192.0.2.1', 'HTTP_ORIGIN' => 'https://192.0.2.1',
		'HTTP_AUTHORIZATION' => 'Bearer fsk_' . $standard->keyId . '_' . $newSecret]);
	checkLanHttp($call($defaults)['body']['data']['url'] === 'wss://192.0.2.1/ws/v1/status'
		&& $call(array_replace($defaults, ['HTTP_HOST' => '192.0.2.1:443']))['status'] === 200, 'Default HTTPS authority failed.');
	echo "LAN management HTTP, snapshots and credential boundaries passed.\n";
} finally {
	if (is_resource($service)) {
		proc_terminate($service);
		proc_close($service);
	}
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($temp, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($temp);
}
