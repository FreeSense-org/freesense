<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Diagnostics\NeighborCommand;
use FreeSense\Http\Diagnostics\NeighborView;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\Diagnostics\SocketView;
use FreeSense\Network\Diagnostics\NeighborFilter;
use FreeSense\Network\Diagnostics\SocketFilter;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkRoutes(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$arpGrant = 'page-diagnostics-arptable';
$ndpGrant = 'page-diagnostics-ndptable';
$socketGrant = 'page-diagnostics-sockets';

// 1. One page grant covers a page's reads and writes; scope and the read-only flag still apply.
checkRoutes(ApiPermission::ArpTable->permits([$arpGrant], ['diagnostics:read']) && !ApiPermission::EditArpTable->permits([$arpGrant], ['diagnostics:read'])
	&& ApiPermission::EditArpTable->permits([$arpGrant], ['diagnostics:write']) && ApiPermission::EditArpTable->permits([$arpGrant], [])
	&& ApiPermission::NdpTable->permits([$ndpGrant], ['diagnostics:read']) && ApiPermission::EditNdpTable->permits([$ndpGrant], ['diagnostics:write'])
	&& ApiPermission::SocketTable->permits([$socketGrant], ['diagnostics:read']), 'The page grants and scopes must govern reads and writes.');
checkRoutes(!ApiPermission::ArpTable->permits([$ndpGrant], []) && !ApiPermission::NdpTable->permits([$arpGrant], [])
	&& !ApiPermission::SocketTable->permits([$arpGrant, $ndpGrant, 'page-diagnostics-routingtables'], [])
	&& !ApiPermission::ArpTable->permits([$arpGrant], ['routing:read']) && !ApiPermission::SocketTable->permits([$socketGrant], ['diagnostics.sockets:write'])
	&& !ApiPermission::EditArpTable->permits([$arpGrant], [], true) && !ApiPermission::EditNdpTable->permits([$ndpGrant, 'user-config-readonly'], [])
	&& !ApiPermission::EditArpTable->permits([$ndpGrant], []) && !ApiPermission::EditNdpTable->permits([$arpGrant], []),
		'Another grant, scope, or a read-only credential reached a neighbor page.');
checkRoutes(ApiPermission::EditNdpTable->value === 'diagnostics.ndp:write' && ApiPermission::EditArpTable->scopeArea() === 'diagnostics', 'The write permission names are wrong.');

// 2. Routes: clean pages, explicit reads and assets.
foreach ([NeighborView::ARP_PAGE, NeighborView::NDP_PAGE, SocketView::PAGE] as $path) {
	checkRoutes(ManagementRoute::resolve($path) === ManagementRoute::Shell, "Page $path must open the shell.");
}
checkRoutes(ManagementRoute::resolve(NeighborView::ARP_PATH) === ManagementRoute::ArpTable && ManagementRoute::resolve(NeighborView::NDP_PATH) === ManagementRoute::NdpTable
	&& ManagementRoute::resolve(SocketView::PATH) === ManagementRoute::SocketTable, 'A neighbor read is unregistered.');
checkRoutes(ManagementRoute::ArpTable->permission() === ApiPermission::ArpTable && ManagementRoute::NdpTable->permission() === ApiPermission::NdpTable
	&& ManagementRoute::SocketTable->permission() === ApiPermission::SocketTable
	&& ManagementRoute::ArpTable->method() === 'GET' && ManagementRoute::ArpTable->publicFile() === null, 'A neighbor read has the wrong grant or method.');
checkRoutes(ManagementRoute::resolve('/assets/diagnostics/neighbors.js') === ManagementRoute::NeighborsScript
	&& ManagementRoute::resolve('/assets/diagnostics/sockets.js') === ManagementRoute::SocketsScript
	&& ManagementRoute::NeighborsScript->publicFile() === ['www/assets/diagnostics/neighbors.js', 'text/javascript']
	&& ManagementRoute::SocketsScript->publicFile() === ['www/assets/diagnostics/sockets.js', 'text/javascript']
	&& ManagementRoute::NeighborsScript->permission() === null && ManagementRoute::SocketsScript->permission() === null, 'The page assets must be explicit public files.');
foreach (['/diagnostics/arp/', '/diagnostics/arp/x', '/api/v1/diagnostics/arp/x', '/api/v1/diagnostics/sockets/x', '/assets/diagnostics/neighbors.css'] as $bad) {
	checkRoutes(ManagementRoute::resolve($bad) === null, "Unregistered path $bad resolved.");
}
$prefix = dirname(__DIR__) . '/src/usr/local';
foreach (['www/assets/diagnostics/neighbors.js', 'www/assets/diagnostics/sockets.js'] as $file) {
	checkRoutes(is_file("$prefix/$file"), "Missing shipped asset $file.");
}

// 3. Registered commands: four paths, one write grant per page, bounded requests, valid descriptors.
$commands = ManagementRouter::systemCommands();
$paths = [];
foreach (NeighborCommand::all() as $id => $command) {
	checkRoutes(array_key_exists($id, $commands) && $commands[$id]->path() === $command->path(), "$id is not a registered System command.");
	$schema = $commands[$id]->schema();
	checkRoutes($schema['method'] === 'PUT' && $schema['encoding'] === 'json' && $schema['path'] === $command->path() && !isset($paths[$schema['path']])
		&& str_starts_with($schema['path'], '/api/v1/diagnostics/') && $schema['maxRequestBytes'] === FormInput::limits($schema)[0]
		&& $commands[$id]->permission() === (str_contains($id, 'Arp') ? ApiPermission::EditArpTable : ApiPermission::EditNdpTable), "Invalid registration for $id.");
	$paths[$schema['path']] = true;
	foreach ($schema['fields'] as $name => $field) {
		checkRoutes(is_bool($field['required'] ?? null), "Declare whether $id.$name is required.");
		ScalarInput::validateDescriptor($field);
	}
}
checkRoutes(array_keys(NeighborCommand::all()['deleteArpEntry']->schema()['fields']) === ['ip']
	&& NeighborCommand::all()['clearNdpTable']->schema()['fields'] === [], 'The command fields are wrong.');
foreach (array_keys($commands) as $id) {
	checkRoutes(array_unique(array_map(static fn($c) => $c->path(), $commands)) === array_map(static fn($c) => $c->path(), $commands), 'Two commands share a path.');
	break;
}

$request = static function (string $id, array|string $body, array $server = []) {
	$json = is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR);
	return FormInput::read($server + ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen($json)], NeighborCommand::all()[$id]->schema(), $json);
};
$refuse = static function (string $id, array|string $body, int $status, string $field = '', array $server = []) use ($request): void {
	try {
		$request($id, $body, $server);
		throw new RuntimeException('An invalid request was accepted: ' . json_encode($body));
	} catch (FormError $error) {
		checkRoutes($error->status === $status && ($field === '' || isset($error->fields[$field])), "Expected $status/$field, got {$error->status}: " . json_encode($error->fields));
	}
};
checkRoutes($request('deleteArpEntry', ['ip' => '192.0.2.9']) === ['ip' => '192.0.2.9'] && $request('deleteNdpEntry', ['ip' => 'fe80::1%em0']) === ['ip' => 'fe80::1%em0']
	&& $request('clearArpTable', '{}') === [] && $request('clearNdpTable', '{}') === [], 'A valid request was changed by validation.');
foreach ([['ip' => '2001:db8::1'], ['ip' => '192.0.2.1/24'], ['ip' => 5], ['ip' => ''], '{}'] as $body) {
	$refuse('deleteArpEntry', $body, 422, 'ip');
}
foreach ([['ip' => str_repeat('a', 65)], ['ip' => "fe80::1\n"], ['ip' => ['x']], '{}'] as $body) {
	$refuse('deleteNdpEntry', $body, 422, 'ip');
}
$refuse('clearArpTable', ['all' => true], 422);
$refuse('deleteArpEntry', ['ip' => '192.0.2.1', 'extra' => 1], 422);
$refuse('deleteArpEntry', '[]', 400);
$refuse('deleteArpEntry', ['ip' => '192.0.2.1'], 415, '', ['CONTENT_TYPE' => 'text/plain']);
$refuse('deleteArpEntry', ['ip' => '192.0.2.1'], 413, '', ['CONTENT_LENGTH' => (string)(NeighborCommand::all()['deleteArpEntry']->schema()['maxRequestBytes'] + 1)]);

// 4. The registry advertises each read only with its grant and each write only with write scope.
$directory = sys_get_temp_dir() . '/fs-neighbor-routes-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('N', 43);
	$configuration = static fn(string $grants, string $scope): string => '<freesense format="2.0"><system><user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv>' . implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", array_filter(explode(' ', $grants))))
		. '</user></system><restapi><enable/><apitoken><username>tester</username><id>000000000001</id><scopes>' . $scope
		. '</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	$reads = [];
	$readers = ['arp' => static function (NeighborFilter $filter) use (&$reads): array {
		$reads[] = ['arp', $filter];
		return ['kind' => 'arp', 'rows' => [], 'total' => 0, 'matched' => 0, 'truncated' => false, 'devices' => [], 'counts' => [], 'resolutionLimited' => false];
	}, 'ndp' => static function (NeighborFilter $filter) use (&$reads): array {
		$reads[] = ['ndp', $filter];
		if ($filter->search === 'boom') {
			throw new RuntimeException('ndp: /dev/secret failed');
		}
		return ['kind' => 'ndp', 'rows' => [], 'total' => 0, 'matched' => 0, 'truncated' => false, 'devices' => [], 'counts' => [], 'resolutionLimited' => false];
	}, 'sockets' => static function (SocketFilter $filter) use (&$reads): array {
		$reads[] = ['sockets', $filter];
		return ['family' => 'ipv4', 'showAll' => false, 'rows' => [], 'total' => 0, 'matched' => 0, 'truncated' => false, 'protocols' => [], 'counts' => ['tcp' => 0, 'udp' => 0]];
	}];
	$router = new ManagementRouter($prefix, $directory, '', '', 0, neighborReaders: $readers);
	$call = static function (string $method, string $uri, array $extra = []) use ($router, $secret): array {
		return $router->dispatch(array_merge(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
			'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret], $extra))->packet();
	};
	$registry = static function (string $xml) use ($store, $call): array {
		$store->save($xml);
		return $call('GET', '/api/v1/forms')['body']['data'];
	};
	$data = $registry($configuration("$arpGrant $ndpGrant $socketGrant", 'diagnostics:write'));
	checkRoutes(array_keys($data['reads']) === ['arp', 'ndp', 'sockets'] && $data['reads']['arp']['path'] === NeighborView::ARP_PATH
		&& $data['reads']['arp']['fields']['state']['choices'] === ['all', 'dynamic', 'permanent', 'incomplete']
		&& $data['reads']['ndp']['fields']['state']['choices'] === ['all', 'dynamic', 'permanent', 'incomplete', 'expired']
		&& $data['reads']['arp']['rowLimits']['allLimit'] === 5000 && isset($data['reads']['arp']['interfaces']), 'The registry lacks the neighbor read descriptors.');
	$operations = (array)$data['operations'];
	checkRoutes(isset($operations['deleteArpEntry'], $operations['clearArpTable'], $operations['deleteNdpEntry'], $operations['clearNdpTable'])
		&& $operations['deleteArpEntry']['path'] === '/api/v1/diagnostics/arp/delete', 'The registry did not offer the write commands.');
	$data = $registry($configuration($arpGrant, 'diagnostics:read'));
	checkRoutes(array_keys($data['reads']) === ['arp'] && !isset($data['operations']->deleteArpEntry) && !isset($data['operations']->clearArpTable),
		'A read-only key must see only the ARP read.');
	$data = $registry($configuration($socketGrant, ''));
	checkRoutes(array_keys($data['reads'] ?? []) === ['sockets'], 'The sockets page grant alone must offer the sockets read.');
	$data = $registry($configuration('page-diagnostics-routingtables', ''));
	checkRoutes(!isset($data['reads']['arp']) && !isset($data['reads']['ndp']) && !isset($data['reads']['sockets']), 'An unrelated diagnostics grant offered a neighbor read.');

	// 5. Reads: authorize first, validate the query, bound the answer, never leak native detail.
	$store->save($configuration("$arpGrant $ndpGrant $socketGrant", 'diagnostics:read'));
	$reads = [];
	foreach ([NeighborView::ARP_PATH, NeighborView::NDP_PATH, SocketView::PATH] as $uri) {
		$answer = $call('GET', $uri . '?limit=5');
		checkRoutes($answer['status'] === 200 && isset($answer['body']['data']['rows']), "Read $uri failed: " . json_encode($answer['body']));
	}
	checkRoutes(count($reads) === 3 && $reads[0][1]->limit === 5 && $reads[0][1]->kind === 'arp' && $reads[1][1]->kind === 'ndp'
		&& $reads[2][1]->limit === 5, 'The readers did not receive the validated filters.');
	$reads = [];
	$call('GET', NeighborView::ARP_PATH . '?interface=wan&state=dynamic&resolve=false&filter=gw');
	checkRoutes($reads[0][1]->device === 'em0' || $reads[0][1]->device === 'wan' || $reads[0][1]->device !== null, 'The interface filter was lost.');
	checkRoutes($reads[0][1]->state === 'dynamic' && $reads[0][1]->resolve === false && $reads[0][1]->search === 'gw', 'The filter fields were lost.');
	$reads = [];
	foreach ([NeighborView::ARP_PATH . '?state=expired' => 422, NeighborView::ARP_PATH . '?limit=1001' => 422, NeighborView::ARP_PATH . '?interface=em0%2F1' => 422,
		NeighborView::ARP_PATH . '?resolve=maybe' => 422, NeighborView::NDP_PATH . '?extra=1' => 400, NeighborView::ARP_PATH . '?limit=1&limit=2' => 400,
		NeighborView::ARP_PATH . '?limit%5B%5D=1' => 400, SocketView::PATH . '?family=ipv5' => 422, SocketView::PATH . '?protocol=tcp%2F4' => 422,
		SocketView::PATH . '?showAll=1' => 422, SocketView::PATH . '?interface=em0' => 400] as $uri => $status) {
		checkRoutes($call('GET', $uri)['status'] === $status, "$uri did not answer $status.");
	}
	checkRoutes($reads === [], 'A reader ran for an invalid query.');
	foreach (['/diagnostics/arp?interface=lan&state=dynamic', '/diagnostics/ndp?limit=10', '/diagnostics/sockets?showAll=true'] as $page) {
		$shell = $call('GET', $page);
		checkRoutes($shell['status'] === 200 && $shell['type'] === 'text/html', "$page must open the shell with its filters in the URL.");
	}
	$down = $call('GET', NeighborView::NDP_PATH . '?filter=boom');
	checkRoutes($down['status'] === 503 && $down['body']['error']['code'] === 'ndp_unavailable'
		&& !str_contains(json_encode($down['body']), 'secret'), 'A reader failure leaked native detail.');
	checkRoutes($call('GET', NeighborView::ARP_PATH, ['REQUEST_METHOD' => 'POST'])['status'] === 405
		&& $call('GET', NeighborView::ARP_PATH, ['REQUEST_METHOD' => 'PUT'])['status'] === 405,
		'Reads accept only GET.');

	$reads = [];
	foreach ([[$configuration($ndpGrant, 'diagnostics:read'), 'another page grant', NeighborView::ARP_PATH],
		[$configuration($arpGrant, 'routing:read'), 'another scope', NeighborView::ARP_PATH],
		[$configuration($arpGrant, 'diagnostics:read'), 'the ARP grant on NDP', NeighborView::NDP_PATH],
			[$configuration($arpGrant . ' ' . $ndpGrant, 'diagnostics:read'), 'the neighbor grants on sockets', SocketView::PATH],
		[$configuration('', 'diagnostics:read'), 'no grant', SocketView::PATH]] as [$xml, $why, $uri]) {
		$store->save($xml);
		checkRoutes($call('GET', $uri . '?limit=1')['status'] === 403 && $call('GET', $uri . '?bogus=1')['status'] === 403, "A neighbor read admitted $why.");
	}
	$unauthenticated = $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => NeighborView::ARP_PATH]);
	checkRoutes($unauthenticated->packet()['status'] === 401 && $reads === [], 'An anonymous read was served, or a reader ran before authorization.');

	// 6. Writes: a read-only scope, another page's grant, or no grant is refused before any process starts.
	foreach ([[$configuration($arpGrant, 'diagnostics:read'), 'a read-only scope'],
		[$configuration($ndpGrant, 'diagnostics:write'), 'the NDP grant on ARP'], [$configuration('', 'diagnostics:write'), 'no grant']] as [$xml,
		$why]) {
		$store->save($xml);
		foreach (['deleteArpEntry', 'clearArpTable'] as $id) {
			checkRoutes($call('PUT', NeighborCommand::all()[$id]->path())['status'] === 403, "The ARP write $id admitted $why.");
		}
	}
	$store->save($configuration($arpGrant, 'diagnostics:write'));
	foreach (['deleteNdpEntry', 'clearNdpTable'] as $id) {
		checkRoutes($call('PUT', NeighborCommand::all()[$id]->path())['status'] === 403, "The NDP write $id admitted the ARP grant.");
	}
	echo "Neighbor grants, routes, registered commands, request limits, query validation and error mapping passed.\n";
} finally {
	foreach (glob("$directory/*") as $file) {
		is_dir($file) ? array_map('unlink', glob("$file/*")) && rmdir($file) : unlink($file);
	}
	rmdir($directory);
}
