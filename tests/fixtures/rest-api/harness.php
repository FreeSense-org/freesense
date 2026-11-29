<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * Browser-test harness for the REST API pages: the real ManagementRouter on a synthetic configuration, one JSON request per input
 * line. Listener processes and the packet filter are not started. Every account, key and address is synthetic.
 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{FormError,ManagementRouter};
use FreeSense\System\RestApi\{RestApiListenerRuntime,RestApiListenerService,RestApiRequestLog,RestApiRuntime};

require dirname(__DIR__, 3) . '/src/usr/local/FreeSense/autoload.php';

final class InputWrapper {
	public static string $body = '';
	private int $position = 0;
	public $context;
	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool { return $path === 'php://input'; }
	public function stream_read(int $count): string { $chunk = substr(self::$body, $this->position, $count); $this->position += strlen($chunk); return $chunk; }
	public function stream_eof(): bool { return $this->position >= strlen(self::$body); }
	public function stream_stat(): array { return []; }
}
final class IdleRuntime implements RestApiListenerRuntime {
	public function running(string $id): bool { return false; }
	public function start(string $id, string $config, array $addresses, int $port): void {}
	public function stop(string $id): void {}
}
ini_set('display_errors', '0');
set_error_handler(static function (int $level, string $message): bool {
	if (!(error_reporting() & $level)) return false;
	throw new RuntimeException('Management I/O failed.');
}, E_WARNING | E_NOTICE);
$in = STDIN;
$out = STDOUT;
stream_wrapper_unregister('php');
stream_wrapper_register('php', InputWrapper::class);

$directory = '/tmp/fs-rest-api-browser';
@mkdir($directory, 0700);
@mkdir('/var/db/freesense', 0700, true);
$hash = password_hash('fixture-pass', PASSWORD_BCRYPT, ['cost' => 4]);
$user = static fn(string $name, int $uid, string $scope, array $privileges, string $descr = ''): string => "<user><name>$name</name><descr>$descr</descr><uid>$uid</uid>"
	. "<scope>$scope</scope><bcrypt-hash>$hash</bcrypt-hash>" . implode('', array_map(static fn(string $p): string => "<priv>$p</priv>", $privileges)) . '</user>';
$key = static fn(string $owner, int $number, string $description, string $extra = ''): string => "<apitoken><username>$owner</username><id>" . sprintf('%012x', $number)
	. '</id><hash>' . str_repeat((string)$number, 64) . "</hash><descr>$description</descr><created>" . (1_760_000_000 + $number * 86400) . "</created>$extra</apitoken>";
$certificate = base64_encode("-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n");
$xml = static fn(bool $enabled): string => '<freesense format="2.0"><system><hostname>fw</hostname><domain>example.test</domain>'
	. $user('admin', 0, 'system', ['page-all'])
	. $user('automation', 2001, 'user', ['page-system-restapi-keys', 'page-status-interfaces'], 'Ansible runner')
	. $user('monitoring', 2002, 'user', ['page-system-restapi-keys', 'page-status-gateways'], 'Monitoring')
	. $user('operator', 2003, 'user', ['page-status-interfaces'], 'Operator without API access')
	. '<webgui><ssl-certref>0123456789abc</ssl-certref></webgui></system>'
	. '<interfaces><wan><enable/><if>em0</if><descr>WAN</descr><ipaddr>dhcp</ipaddr></wan><lan><enable/><if>em1</if><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. "<cert><refid>0123456789abc</refid><descr>webConfigurator default</descr><crt>$certificate</crt><prv>$certificate</prv></cert>"
	. '<lan_webui><mode>enabled</mode></lan_webui>'
	. '<restapi>' . ($enabled ? '<enable/>' : '') . '<allowednetworks>192.0.2.0/24 2001:db8::/48</allowednetworks><log_level>changes</log_level>'
	. '<apilistener><id>0a1b2c3d</id><enable/><descr>Public API for monitoring and automation</descr><address>wan</address><port>8443</port><certref>0123456789abc</certref><readonly/><allowednetworks>203.0.113.0/24</allowednetworks><ratelimit>10</ratelimit><firewall/></apilistener>'
	. '<apilistener><id>1a2b3c4d</id><address>lan</address><port>9443</port><certref>0123456789abc</certref><ratelimit>0</ratelimit></apilistener>'
	. $key('automation', 1, 'Ansible on mgmt01') . $key('monitoring', 2, 'Prometheus exporter', '<readonly/><scopes>interfaces:read</scopes>')
	. $key('automation', 3, 'Old laptop', '<revoked>1760500000</revoked>') . $key('operator', 4, 'Key of an account without access')
	. $key('monitoring', 5, 'Temporary', '<expires>1700000000</expires>')
	. '</restapi></freesense>';

$store = new ConfigurationStore($directory);
$log = new RestApiRequestLog();
$runtime = new RestApiRuntime(new RestApiListenerService('/tmp/fs-rest-api-run', new IdleRuntime()), static fn() => throw new RuntimeException('No packet filter.'));
$router = new ManagementRouter('/check/freesense/src/usr/local', $directory, '', '', 0, apiRuntime: $runtime);

$reset = static function (bool $enabled, bool $empty, bool $allowHttp = false) use ($store, $directory, $xml, $log): void {
	foreach (glob($directory . '/*.json') as $file) unlink($file);
	$text = $xml($enabled);
	// As an imported 1.2 configuration would carry it.
	if ($allowHttp) $text = str_replace('<restapi>', '<restapi><allowhttp/>', $text);
	if ($empty) $text = preg_replace('~<apitoken>.*</apitoken>|<apilistener>.*</apilistener>~s', '', $text);
	file_put_contents($directory . '/config.xml', $text);
	chmod($directory . '/config.xml', 0600);
	$log->clear();
	@mkdir('/var/run/freesense-rest-api', 0755);
	file_put_contents('/var/run/freesense-rest-api/status.json', json_encode(['listeners' => ['0a1b2c3d' => ['state' => 'error', 'addresses' => ['198.51.100.7'],
		'error' => 'Address already in use.']]]));
	if ($empty) return;
	file_put_contents($directory . '/rest-api-last-used.json', json_encode(['000000000001' => ['time' => time() - 120, 'ip' => '192.0.2.40'],
		'000000000002' => ['time' => time() - 7200, 'ip' => '203.0.113.9']]));
	chmod($directory . '/rest-api-last-used.json', 0600);
	$settings = new \FreeSense\System\RestApi\RestApiSettings([], 'all', 30, 10);
	for ($i = 40; $i > 0; $i--) {
		$bad = $i % 7 === 0;
		$log->write($settings, ['t' => time() - $i * 1700, 'ip' => $i % 3 ? '192.0.2.40' : '203.0.113.9', 'm' => $i % 5 ? 'GET' : 'PUT',
			'p' => $i % 3 ? '/api/v1/status/nics' : '/api/v1/firewall/rules', 's' => $bad ? 403 : 200, 'ms' => 4 + $i, 'k' => $i % 3 ? '000000000001' : '000000000002',
			'u' => $i % 3 ? 'automation' : 'monitoring', 'l' => $i % 4 ? '' : '0a1b2c3d', 'c' => $bad ? 'forbidden' : '', 'ua' => 'ansible-httpget']);
	}
};
$reset(true, false);

while (($line = fgets($in)) !== false) {
	$request = json_decode($line, true, flags: JSON_THROW_ON_ERROR);
	if (isset($request['control'])) {
		$reply = match ($request['control']) {
			'reset' => (static function () use ($reset, $request): array { $reset($request['enabled'] ?? true, $request['empty'] ?? false, $request['allowhttp'] ?? false); return ['ok' => true]; })(),
			'config' => ['xml' => file_get_contents($directory . '/config.xml')],
			default => ['error' => 'unknown control'],
		};
		fwrite($out, json_encode($reply) . "\n");
		continue;
	}
	InputWrapper::$body = (string)($request['body'] ?? '');
	$server = ['HTTP_HOST' => '127.0.0.1:' . $request['port'], 'SERVER_PORT' => $request['port'], 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => $request['method'], 'REQUEST_URI' => $request['uri'], 'CONTENT_LENGTH' => (string)strlen(InputWrapper::$body)];
	foreach ($request['headers'] as $name => $value) {
		$name = strtoupper(str_replace('-', '_', $name));
		$server[$name === 'CONTENT_TYPE' ? 'CONTENT_TYPE' : 'HTTP_' . $name] = $value;
	}
	try {
		$packet = $router->dispatch($server)->packet();
	} catch (FormError $error) {
		$packet = $error->response()->packet();
	} catch (Throwable $error) {
		$packet = ['status' => 503, 'type' => 'application/json', 'headers' => [],
			'body' => ['error' => ['code' => 'unavailable', 'message' => 'Harness: ' . get_class($error) . ' ' . $error->getMessage()]]];
	}
	fwrite($out, json_encode($packet, JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
}
