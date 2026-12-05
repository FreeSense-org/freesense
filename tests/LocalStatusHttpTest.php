<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise the operator CLI and authenticated loopback HTTP requests using one disposable config. */
function expectHttp(bool $ok, string $message): void
{
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$base = dirname(__DIR__) . '/src/usr/local';
$dir = sys_get_temp_dir() . '/freesense-http-' . bin2hex(random_bytes(8));
$env = ['FREESENSE_CONFIG_DIR' => $dir] + getenv();
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$key = 'fsk_000000000001_' . $secret;
$cli = static function (string $action, string $input = '') use ($base, $env): array {
	$proc = proc_open([PHP_BINARY, "$base/sbin/freesense-config", $action],
		[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, env_vars: $env);
	fwrite($pipes[0], $input);
	fclose($pipes[0]);
	$out = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	return [proc_close($proc), $out];
};
$server = null;
try {
	$workDir = sys_get_temp_dir();
	$relative = basename($dir) . '-relative';
	$bad = proc_open([PHP_BINARY, "$base/sbin/freesense-config", 'init'],
		[2 => ['file', '/dev/null', 'w']], $pipes, $workDir, ['FREESENSE_CONFIG_DIR' => $relative] + $env);
	expectHttp(proc_close($bad) !== 0 && !file_exists("$workDir/$relative"), 'Invalid relative directory created state.');
	expectHttp($cli('init')[0] === 0, 'CLI initialization failed.');
	$config = '<freesense format="2.0"><interfaces/><system><user><name>operator</name>'
		. '<priv>page-system-restapi-keys</priv><priv>page-status-interfaces</priv></user></system>'
		. '<restapi><enable/><apitoken><username>operator</username><id>000000000001</id>'
		. '<scopes>status:read</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	expectHttp($cli('restore', $config)[0] === 0, 'CLI restore failed.');
	expectHttp($cli('restore', '<pfsense/>')[0] !== 0 && $cli('backup') === [0, $config], 'Rejected CLI restore changed backup.');

	$socket = stream_socket_server('tcp://127.0.0.1:0');
	$address = stream_socket_get_name($socket, false);
	fclose($socket);
	$server = proc_open([PHP_BINARY, '-S', $address, '-t', "$base/www", "$base/FreeSense/web/index.php"],
		[1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, env_vars: $env);
	$ready = false;
	for ($i = 0; $i < 100; $i++) {
		$probe = @stream_socket_client('tcp://' . $address, timeout: 0.1);
		if ($probe !== false) {
			fclose($probe);
			$ready = true;
			break;
		}
		usleep(20000);
	}
	expectHttp($ready, 'Local PHP test server failed to start.');
	$request = static function (string $path, string $credential = '', string $method = 'GET', ?string $body = null,
		array $extra = []) use ($address): array {
		$headers = $credential === '' ? $extra : [...$extra, 'Authorization: Bearer ' . $credential];
		$ctx = stream_context_create(['http' => ['ignore_errors' => true, 'follow_location' => 0, 'timeout' => 3,
			'method' => $method, 'header' => $headers, 'content' => $body ?? '']]);
		$result = file_get_contents("http://$address$path", context: $ctx);
		$headers = http_get_last_response_headers();
		return [(int)explode(' ', $headers[0])[1], $result];
	};
	$url = '/api/v1/status/nics';
	[$code, $shell] = $request('/');
	expectHttp($code === 200 && str_contains($shell, '/assets/shell/app.js') && !str_contains($shell, $secret), 'Management shell unavailable.');
	foreach (['/overview', '/firewall', '/interfaces', '/interfaces/wan', '/interfaces/ipv6', '/services/dns', '/services/dhcp/lan'] as $page) {
		expectHttp($request($page) === [200, $shell], 'Deep link returned a different shell.');
	}
	foreach (['/assets/shell/app.css', '/assets/shell/app.js'] as $asset) {
		expectHttp($request($asset)[0] === 200, 'Unserved registered management asset.');
	}
	foreach (['/status-router.php', '/index.php', '/FreeSense/web/index.php', '/does-not-exist', '/assets/private.txt'] as $unknown) {
		expectHttp($request($unknown)[0] === 404, 'Unregistered public route resolved.');
	}
	expectHttp($request('/', extra: ['Host: unrelated.example'])[0] === 403, 'Untrusted Host reached management.');
	expectHttp($request($url, $key, 'POST')[0] === 405, 'Unexpected method accepted.');
	foreach (['if[]=wan', 'if=wan&if=lan', 'unused=1', 'if=lo%00'] as $invalid) {
		expectHttp($request("$url?$invalid", $key)[0] === 400, 'Invalid query reached interface handler.');
	}
	expectHttp($request($url)[0] === 401 && $request($url, 'bad')[0] === 401, 'Missing or invalid key accepted.');
	expectHttp($request($url, $key) === [200, '{"data":[]}'], 'Authenticated list failed.');
	expectHttp($request($url . '/unknown', $key)[0] === 404, 'Missing assignment not reported.');
	expectHttp($request('/dashboard/interfaces', $key)[0] === 200, 'Dashboard request failed.');
	$rules = '/api/v1/firewall/rules';
	$nat = '/api/v1/firewall/nat/outbound-mode';
	$ticket = '/api/v1/status/live-ticket';
	$who = '/api/v1/session';
	$state = static fn(string $url): array => json_decode($request($url, $key)[1], true, flags: JSON_THROW_ON_ERROR)['data'];
	expectHttp($state($who)['permissions'] === ['interfaces' => true, 'firewall' => false, 'nat' => false, 'packages' => false, 'wan' => false,
		'resolver' => false, 'dhcp' => false, 'ipv6' => false, 'aliases' => false, 'aliasEditor' => false, 'portForwards' => false,
		'portForwardEditor' => false]
		&& $request($rules, $key)[0] === 403, 'Interface status leaked firewall access.');
	$origin = ['Origin: http://' . $address, 'Content-Type: application/json', 'X-FreeSense-Command: liveTicket'];
	expectHttp($request($ticket, $key, 'POST', '{}', ['Origin: http://other.invalid', 'Content-Type: application/json', 'X-FreeSense-Command: liveTicket'])[0] === 403
		&& $request($ticket, $key, 'POST', '{}', ['Origin: http://' . $address, 'Content-Type: text/plain', 'X-FreeSense-Command: liveTicket'])[0] === 415
		&& $request($ticket, $key, 'POST', '{"extra":true}', $origin)[0] === 422
		&& $request($ticket, $key, 'POST', str_repeat(' ', 255) . '{}', $origin)[0] === 413
		&& $request($ticket, $key, 'POST', '{}', $origin)[0] === 503, 'Live ticket boundary accepted unexpected input or offered an offline stream.');
	$fwConfig = str_replace(['page-status-interfaces', 'status:read'], ['api-firewall-rules-write', 'firewall.rules:write'], $config);
	expectHttp($cli('restore', $fwConfig)[0] === 0 && $request($url, $key)[0] === 403 && $request($nat, $key)[0] === 403
		&& $state($who)['permissions'] === ['interfaces' => false, 'firewall' => true, 'nat' => false, 'packages' => false, 'wan' => false,
			'resolver' => false, 'dhcp' => false, 'ipv6' => false, 'aliases' => false, 'aliasEditor' => false, 'portForwards' => false,
			'portForwardEditor' => false, 'easyRule' => true]
		&& $state($rules)['rules'] === [] && $state($rules)['outbound_nat'] === null, 'Firewall rules exposed separately protected data.');
	$fwConfig = str_replace(['</user>', 'firewall.rules:write</scopes>'],
		['<priv>page-firewall-nat-outbound</priv></user>', 'firewall.rules:write firewall.nat:read</scopes>'], $fwConfig);
	expectHttp($cli('restore', $fwConfig)[0] === 0 && $state($rules)['outbound_nat'] === 'disabled'
		&& $state($nat)['mode'] === 'disabled', 'Rules and NAT grants did not resolve independently.');
	$forms = '/api/v1/forms';
	$write = static fn(string $id, string $path, string $body, string $contentType = 'application/json'): array =>
		$request($path, $key, 'PUT', $body, ['Origin: http://' . $address, 'Content-Type: ' . $contentType, 'X-FreeSense-Command: ' . $id]);
	$operations = $state($forms)['operations'];
	$forwards = '/api/v1/firewall/nat/port-forwards';
	expectHttp($request('/firewall/nat/port-forwards') === [200, $shell] && $request($forwards)[0] === 401
		&& $request($forwards . '?order=1', $key)[0] === 400 && $request($forwards, $key, 'POST')[0] === 405,
		'Port-forward router accepted an undeclared path, query or write method.');
	foreach ([
		['page-firewall-nat-portforward', 'firewall.nat:read', true, false, false],
		['page-firewall-nat-portforward', 'firewall.nat:write', true, false, true],
		['page-firewall-nat-portforward-edit', 'firewall.nat:write', false, true, false],
		['page-firewall-nat-portforward-edit', 'firewall.nat:read', false, false, false],
		['page-firewall-nat-outbound', 'firewall.nat:write', false, false, false],
		['api-firewall-nat-read', 'firewall.nat:write', true, false, false],
		['api-firewall-nat-write', 'firewall.nat:read', true, false, false],
		['api-firewall-nat-write', 'firewall.nat:write', true, true, true],
		['api-firewall-nat-write</priv><priv>user-config-readonly', 'firewall.nat:write', true, false, false],
		['page-firewall-nat-portforward', 'firewall.rules:write', false, false, false],
	] as [$grant, $scope, $read, $edit, $manage]) {
		expectHttp($cli('restore', str_replace(['page-status-interfaces', 'status:read'], [$grant, $scope], $config))[0] === 0,
			'Could not select port-forward fixture authority.');
		$offered = $state($forms)['operations'];
		$identity = $state($who)['permissions'];
		expectHttp($request($forwards, $key)[0] === ($read ? 200 : 403) && $identity['portForwards'] === $read
			&& $identity['portForwardEditor'] === $edit, 'The port-forward list or editor used the wrong grant.');
		foreach (['createPortForward' => ['', $edit], 'editPortForward' => ['/edit', $edit], 'removePortForward' => ['/remove', $manage],
			'setPortForwardEnabled' => ['/enabled', $manage], 'movePortForward' => ['/move', $manage]] as $id => [$suffix, $allowed]) {
			expectHttp(isset($offered[$id]) === $allowed && $write($id, $forwards . $suffix, '{}')[0] === ($allowed ? 422 : 403),
				'The port-forward command failed to enforce its page grant and credential scope.');
		}
	}
	$aliases = '/api/v1/firewall/aliases';
	$removeAlias = $aliases . '/remove';
	expectHttp($request('/firewall/aliases')[0] === 200 && $request($aliases)[0] === 401
		&& $request($aliases, $key)[0] === 403 && !isset($operations['saveAddressAlias'], $operations['removeAddressAlias'])
		&& $write('saveAddressAlias', $aliases, '{}')[0] === 403, 'Firewall rule access exposed address aliases.');
	foreach ([
		['page-firewall-aliases', 'firewall.aliases:read', true, false, false],
		['page-firewall-aliases', 'firewall.aliases:write', true, false, true],
		['page-firewall-alias-edit', 'firewall.aliases:write', false, true, false],
		['page-firewall-alias-edit', 'firewall.aliases:read', false, false, false],
		['page-firewall-aliases</priv><priv>page-firewall-alias-edit', 'firewall.aliases:write', true, true, true],
		['api-firewall-aliases-read', 'firewall.aliases:write', true, false, false],
		['page-firewall-aliases', 'firewall.rules:write', false, false, false],
		['api-firewall-aliases-write', 'firewall.aliases:write', true, true, true],
	] as [$grant, $scope, $readable, $save, $remove]) {
		$onlyAliases = str_replace(['page-status-interfaces', 'status:read'], [$grant, $scope], $config);
		expectHttp($cli('restore', $onlyAliases)[0] === 0 && $request($aliases, $key)[0] === ($readable ? 200 : 403)
			&& $state($who)['permissions']['aliases'] === $readable && $state($who)['permissions']['aliasEditor'] === $save
			&& $request($rules, $key)[0] === 403,
			'Alias read privileges did not enforce both the owner grant and the token scope.');
		$offered = $state($forms)['operations'];
		if ($save && !$readable) {
			$body = ['revision' => $offered['saveAddressAlias']['currentRevision'], 'name' => 'DeskGroup', 'members' => ['192.0.2.8']];
			[$savedStatus, $savedReceipt] = $write('saveAddressAlias', $aliases, json_encode($body, JSON_THROW_ON_ERROR));
			$receipt = json_decode($savedReceipt, true, flags: JSON_THROW_ON_ERROR)['data'];
			expectHttp($savedStatus === 200 && array_keys($receipt) === ['revision'] && $receipt['revision'] !== $body['revision']
				&& $request($aliases, $key)[0] === 403, 'An edit-only account must receive an opaque receipt without alias memberships.');
		}
		foreach (['saveAddressAlias' => $aliases, 'removeAddressAlias' => $removeAlias] as $id => $path) {
			$writable = $id === 'saveAddressAlias' ? $save : $remove;
			expectHttp(isset($offered[$id]) === $writable && $write($id, $path, '{}')[0] === ($writable ? 422 : 403),
				'Alias command privileges did not enforce the independent write scope.');
		}
	}
	expectHttp($request($removeAlias, $key)[0] === 405 && $request($aliases . '?name=test', $key)[0] === 400,
		'Alias operations accepted an undeclared query or method.');
	expectHttp($cli('restore', $fwConfig)[0] === 0, 'Unable to restore rules fixture.');
	expectHttp(isset($operations['importRules'], $operations['saveRules']) && !isset($operations['natMode'])
		&& $write('natMode', $nat, '{}')[0] === 403, 'Read-only NAT grant offered a write.');
	$both = str_replace(['firewall.nat:read', '<interfaces/>'], ['firewall.nat:write',
		'<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>em1</if></wan></interfaces>'], $fwConfig);
	expectHttp($cli('restore', $both)[0] === 0 && isset($state($forms)['operations']['natMode']), 'Authorized NAT form unavailable.');
	$rev = $state($nat)['revision'];
	$payload = json_encode(['revision' => $rev, 'mode' => 'automatic'], JSON_THROW_ON_ERROR);
	expectHttp($request($nat, $key, 'PUT', $payload, ['Origin: http://' . $address, 'Content-Type: application/json'])[0] === 400
		&& $request($nat, $key, 'POST', $payload, $origin)[0] === 405, 'Ordinary form request reached a write.');
	expectHttp($write('natMode', $nat, $payload)[0] === 200 && $state($nat)['mode'] === 'automatic'
		&& $write('natMode', $nat, $payload)[0] === 409, 'Single setting write or stale revision failed.');
	$rev = $state($rules)['revision'];
	$row = ['action' => 'pass', 'enabled' => true, 'source' => '192.0.2.2', 'destination' => 'any', 'protocol' => 'tcp', 'destination_port' => 443];
	$payload = json_encode(['revision' => $rev, 'rules' => [$row]], JSON_THROW_ON_ERROR);
	expectHttp($write('saveRules', $rules, str_replace('"pass"', '"allow"', $payload))[0] === 422
		&& $write('saveRules', $rules, str_replace('"tcp"', '"tcp","protocol":"udp"', $payload))[0] === 400
		&& $write('saveRules', $rules, '{"extra":1,' . substr($payload, 1))[0] === 422
		&& $state($rules)['revision'] === $rev, 'Rejected multi-field input changed the policy.');
	expectHttp($write('saveRules', $rules, $payload)[0] === 200 && $state($rules)['rules'][0]['destination_port'] === 443, 'Rule form failed.');
	$rev = $state($rules)['revision'];
	$boundary = 'fs-' . bin2hex(random_bytes(12));
	$parts = "--$boundary\r\nContent-Disposition: form-data; name=\"revision\"\r\n\r\n$rev\r\n"
		. "--$boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rules.json\"\r\nContent-Type: application/json\r\n\r\n";
	$end = "\r\n--$boundary--\r\n";
	$type = 'multipart/form-data; boundary=' . $boundary;
	$import = $rules . '/import';
	$third = "\r\n--$boundary\r\nContent-Disposition: form-data; name=\"revision\"\r\n\r\n$rev";
	expectHttp($write('importRules', $import, $parts . 'null' . $end, $type)[0] === 422
		&& $write('importRules', $import, $parts . '[]' . $third . $end, $type)[0] === 400
		&& $state($rules)['revision'] === $rev, 'Invalid or duplicate upload fields changed the rules.');
	expectHttp($write('importRules', $import, $parts . '[]' . $end, $type)[0] === 200
		&& $state($rules)['rules'] === [] && $state($nat)['mode'] === 'automatic', 'Uploaded draft damaged other settings.');
	foreach (['status:read' => 'logs:read', 'page-status-interfaces' => 'page-unrelated'] as $grant => $replacement) {
		expectHttp($cli('restore', str_replace($grant, $replacement, $config))[0] === 0
			&& $request($url, $key)[0] === 403, 'Missing grant did not deny access.');
	}
	$dns = '/api/v1/services/dns/forwarders';
	$operation = 'saveDnsForwarders';
	$host = '<hosts><host>printer</host><domain>office.test</domain><ip>192.0.2.30</ip></hosts>';
	$readDns = str_replace(['page-status-interfaces', 'status:read', '<interfaces/>'],
		['page-services-dnsresolver', 'services.dns:read', "<interfaces/><unbound><enable/>$host</unbound>"], $config);
	expectHttp($request($dns, $key)[0] === 403 && $cli('restore', $readDns)[0] === 0, 'Unrelated permissions exposed DNS settings.');
	$advanced = '/api/v1/services/dns/advanced';
	expectHttp($request($advanced, $key)[0] === 403, 'General DNS grant exposed advanced settings.');
	$advancedOnly = str_replace('page-services-dnsresolver', 'page-services-dnsresolver-advanced', $readDns);
	expectHttp($cli('restore', $advancedOnly)[0] === 0 && $request($advanced, $key)[0] === 200
		&& $request($dns, $key)[0] === 403 && !isset($state($forms)['operations']['saveResolverOptions'])
		&& $write('saveResolverOptions', $advanced, '{}')[0] === 403, 'Advanced read-only permission leaked other access.');
	expectHttp($cli('restore', $readDns)[0] === 0, 'Could not restore DNS grant.');
	$original = $state($dns);
	$values = ['revision' => $original['revision'], 'forwarders' => ['192.0.2.53', '2001:db8::53']];
	$sendDns = static fn(array $input): int => $write($operation, $dns, json_encode($input, JSON_THROW_ON_ERROR))[0];
	expectHttp($original['enabled'] && $original['forwarders'] === [] && $state($who)['permissions']['resolver']
		&& !isset($state($forms)['operations'][$operation]) && $sendDns($values) === 403, 'Read-only DNS scope allowed an edit.');
	expectHttp($cli('restore', str_replace('services.dns:read', 'services.dns:write', $readDns))[0] === 0, 'Could not grant DNS write scope.');
	expectHttp($state($forms)['operations'][$operation]['fields']['forwarders']['items']['format'] === 'dnsEndpoint'
		&& $sendDns($values) === 200 && $state($dns)['forwarders'] === $values['forwarders'] && str_contains($cli('backup')[1], $host),
		'DNS edit did not preserve ordered upstreams, host overrides or its public schema.');
	$saved = $state($dns);
	$backup = $cli('backup')[1];
	foreach ([['::1'], ['0.0.0.1'], ['224.0.0.1'], ['127.0.0.1'], ['192.0.2.53', '192.0.2.53']] as $invalid) {
		expectHttp($sendDns(['revision' => $saved['revision'], 'forwarders' => $invalid]) === 422, 'Invalid DNS upstream list was accepted.');
	}
	expectHttp($sendDns($values) === 409 && $backup === $cli('backup')[1], 'A refused edit modified DNS settings.');
	expectHttp($sendDns(['revision' => $saved['revision'], 'forwarders' => []]) === 200 && $state($dns) === $original,
		'Clearing all upstreams failed to restore local-only DNS.');
	$tlsValues = ['revision' => $original['revision'], 'tls' => true, 'forwarders' => ['2001:db8::53#DOT.Example.']];
	expectHttp($sendDns($tlsValues) === 200 && $state($dns)['tls'], 'Default DNS transport was not saved.');
	$encrypted = $state($dns);
	expectHttp($sendDns(['revision' => $encrypted['revision'], 'forwarders' => ['2001:0db8::53']]) === 200
		&& $state($dns) === $encrypted, 'An addresses-only client changed certificate identity or transport.');
	expectHttp($sendDns(['revision' => $encrypted['revision'], 'tls' => false, 'forwarders' => $encrypted['forwarders']]) === 200
		&& $sendDns(['revision' => $encrypted['revision'], 'forwarders' => []]) === 409, 'A transport change failed to invalidate a stale edit.');
	$dhcp = '/api/v1/services/dhcp/lan';
	$saveDhcp = '/api/v1/services/dhcp/interface';
	$ipv6 = '/api/v1/interfaces/ipv6';
	$readIpv6 = str_replace(['page-status-interfaces', 'status:read'], ['page-interfaces', 'interfaces.ipv6:read'], $config);
	expectHttp($request($ipv6, $key)[0] === 403 && $cli('restore', $readIpv6)[0] === 0, 'An unrelated credential read IPv6 settings.');
	expectHttp(!$state($ipv6)['enabled'] && $state($who)['permissions']['ipv6'] && !$state($who)['permissions']['wan']
		&& !isset($state($forms)['operations']['saveStaticIpv6']) && $write('saveStaticIpv6', $ipv6, '{}')[0] === 403,
		'Read-only IPv6 scope exposed a write or another interface page.');
	$oldRevision = $state($ipv6)['revision'];
	$assigned = '<interfaces><lan><if>em0</if><enable/></lan><wan><if>em1</if><enable/></wan></interfaces>';
	$writeIpv6 = str_replace(['interfaces.ipv6:read', '<interfaces/>'], ['interfaces.ipv6:write', $assigned], $readIpv6);
	expectHttp($cli('restore', $writeIpv6)[0] === 0 && $state($ipv6)['revision'] !== $oldRevision,
		'Reassigning the interfaces did not invalidate an IPv6 edit.');
	$clear = static fn(string $rev): int => $write('saveStaticIpv6', $ipv6, json_encode(['revision' => $rev, 'enabled' => false]))[0];
	expectHttp($clear($oldRevision) === 409, 'A stale IPv6 form cleared a changed assignment.');
	$unchanged = $state($ipv6)['revision'];
	$otherEdit = str_replace('</system>', '<hostname>lab-router</hostname></system>', $writeIpv6);
	expectHttp($cli('restore', $otherEdit)[0] === 0 && $state($ipv6)['revision'] === $unchanged && $clear($unchanged) === 200,
		'An unrelated System edit prevented updating the IPv6 draft.');
	$lan = '<interfaces><lan><if>em0</if><enable/><ipaddr>192.0.2.15</ipaddr><subnet>24</subnet></lan></interfaces>';
	$readDhcp = str_replace(['page-status-interfaces', 'status:read', '<interfaces/>'],
		['page-services-dhcpserver', 'services.dhcp:read', $lan], $config);
	expectHttp($request($dhcp, $key)[0] === 403 && $cli('restore', $readDhcp)[0] === 0, 'Unrelated privileges exposed DHCP settings.');
	$baseDhcp = $state($dhcp);
	expectHttp(!$baseDhcp['enabled'] && $baseDhcp['cidr'] === '192.0.2.15/24' && $state($who)['permissions']['dhcp']
		&& !isset($state($forms)['operations']['saveDhcpServer']) && $write('saveDhcpServer', $saveDhcp, '{}')[0] === 403,
		'Read-only DHCP scope offered a write.');
	expectHttp($cli('restore', str_replace('services.dhcp:read', 'services.dhcp:write', $readDhcp))[0] === 0, 'Could not grant DHCP write scope.');
	$schema = $state($forms)['operations']['saveDhcpServer'];
	$pool = array_column($baseDhcp['checks'], null, 'kind')['ipv4PoolOn'] ?? [];
	expectHttp(($pool['cidr'] ?? '') === $baseDhcp['cidr'] && $pool['field'] === 'to', 'Authorized operation omitted the saved LAN pool constraint.');
	$data = ['revision' => $baseDhcp['revision'], 'enabled' => true, 'from' => '192.0.2.20', 'to' => '192.0.2.30',
		'routerMode' => 'none', 'defaultLease' => 120, 'maxLease' => 600];
	$sendDhcp = static fn(array $input): array => $write('saveDhcpServer', $saveDhcp, json_encode(['interface' => 'lan'] + $input, JSON_THROW_ON_ERROR));
	foreach ([['from' => '192.0.2.14'], ['to' => '192.0.3.30'], ['from' => '192.0.2.40']] as $bad) {
		[$status, $body] = $sendDhcp(array_replace($data, $bad));
		expectHttp($status === 422 && isset(json_decode($body, true)['error']['fields']['to'])
			&& $state($dhcp) === $baseDhcp, 'Rejected DHCP pool changed settings or omitted the field error.');
	}
	expectHttp($sendDhcp($data)[0] === 200 && $state($dhcp)['to'] === '192.0.2.30' && $sendDhcp($data)[0] === 409,
		'Authorized DHCP save or stale editor handling failed.');
	foreach (['<disabled/>', '<expires>1970-01-01</expires>'] as $element) {
		expectHttp($cli('restore', str_replace('</user>', $element . '</user>', $config))[0] === 0
			&& $request($url, $key)[0] === 401, 'Disabled or expired account accepted.');
	}
	foreach (['<revoked/>', '<expires>1</expires>'] as $element) {
		expectHttp($cli('restore', str_replace('</apitoken>', $element . '</apitoken>', $config))[0] === 0
			&& $request($url, $key)[0] === 401, 'Revoked or expired key accepted.');
	}
	if (PHP_OS === 'FreeBSD') {
		$live = str_replace('<interfaces/>', '<interfaces><lan><if>lo0</if><enable/><descr>Loopback</descr></lan></interfaces>', $config);
		expectHttp($cli('restore', $live)[0] === 0, 'Could not configure the lab interface.');
		[$code, $body] = $request($url, $key);
		expectHttp($code === 200 && array_column(json_decode($body, true, flags: JSON_THROW_ON_ERROR)['data'], 'device') === ['lo0'],
			'Live authenticated HTTP list failed.');
		[$code, $body] = $request($url . '/lan', $key);
		expectHttp($code === 200 && json_decode($body, true, flags: JSON_THROW_ON_ERROR)['data']['mtu'] > 0,
			'Live authenticated HTTP detail failed.');
		expectHttp(str_contains($request('/dashboard/interfaces?name=lan', $key)[1], '127.0.0.1'),
			'Live authenticated dashboard did not render the loopback address.');
	}
	echo "LocalStatusHttpTest OK\n";
} finally {
	if (is_resource($server)) {
		proc_terminate($server);
		proc_close($server);
	}
	if (is_dir($dir)) {
		foreach (array_diff(scandir($dir), ['.', '..']) as $file) {
			unlink($dir . '/' . $file);
		}
		rmdir($dir);
	}
}
