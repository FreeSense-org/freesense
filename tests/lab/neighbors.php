<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Diagnostics\NeighborCommand;
use FreeSense\Network\Diagnostics\NeighborFilter;
use FreeSense\Network\Diagnostics\NeighborTable;
use FreeSense\Network\Diagnostics\SocketFilter;
use FreeSense\Network\Diagnostics\SocketTable;

/*
 * Native checks of the ARP, NDP and socket readers and of the delete and clear actions on FreeBSD.
 *   neighbors.php <prefix> host            read-only: the live tables of this system
 *   neighbors.php <prefix> jail <device> <peer-v4> <peer-v6> <static-v4> <static-v6> <peer-link-local>
 *                                          inside a vnet jail whose only interface is the epair <device>
 */
if (PHP_OS !== 'FreeBSD' || !in_array($argc, [3, 9], true)) {
	throw new RuntimeException('Supply a lab prefix and a mode (host, or jail with its device and addresses).');
}
$prefix = $argv[1];
require "$prefix/FreeSense/autoload.php";
function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function native(string ...$argv): string {
	$process = proc_open($argv, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
	$out = stream_get_contents($pipes[1]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	proc_close($process);
	return (string)$out;
}
$plain = static fn(string $kind, array $query = []) => (new NeighborTable($kind))->read(NeighborFilter::fromInput($kind, ['resolve' => 'false'] + $query, []));

if ($argv[2] === 'host') {
	foreach (['arp', 'ndp'] as $kind) {
		$read = $plain($kind, ['allRows' => 'true']);
		$lines = array_filter(explode("\n", trim(native($kind === 'arp' ? '/usr/sbin/arp' : '/usr/sbin/ndp', '-an'))));
		$expected = count($lines) - ($kind === 'ndp' ? 1 : 0);
		check($read['total'] === $expected && count($read['rows']) === $expected, "$kind: the reader saw {$read['total']} entries, the tool printed $expected.");
		echo "host $kind: $expected entries, counts " . json_encode($read['counts']) . ", interfaces " . implode(',', $read['devices']) . ".\n";
	}
	foreach ([4, 6] as $family) {
		foreach ([false, true] as $all) {
			$filter = SocketFilter::fromInput(['family' => "ipv$family", 'showAll' => $all ? 'true' : 'false', 'allRows' => 'true']);
			$read = (new SocketTable())->read($filter);
			$lines = array_filter(explode("\n", trim(native(...['/usr/bin/sockstat', "-$family", ...($all ? [] : ['-l']), '-w']))));
			check($read['total'] === count($lines) - 1 && $read['total'] > 0, "sockstat -$family " . ($all ? 'all' : 'listening')
				. ": {$read['total']} rows against " . (count($lines) - 1) . '.');
			echo "host sockets ipv$family " . ($all ? 'all' : 'listening')
				. ": {$read['total']} rows, tcp {$read['counts']['tcp']}, udp {$read['counts']['udp']}, protocols " . implode(',', $read['protocols'])
				. ".\n";
		}
	}
	exit;
}

[, , , $device, $peer4, $peer6, $static4, $static6, $peerLocal] = $argv;
$by = static fn(array $read): array => array_column($read['rows'], null, 'ip');

// Static entries are permanent; replies from the peer make dynamic entries; an unanswered host is incomplete.
$arp = $plain('arp', ['allRows' => 'true']);
$rows = $by($arp);
check(($rows[$static4]['state'] ?? '') === 'permanent' && $rows[$static4]['mac'] === '02:00:00:00:00:50' && $rows[$static4]['device'] === $device,
	'The static ARP entry is not permanent.');
check(($rows[$peer4]['state'] ?? '') === 'dynamic' && $rows[$peer4]['expires'] > 0 && $rows[$peer4]['expires'] <= 1200
	&& preg_match('/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/', $rows[$peer4]['mac']) === 1, 'The learned ARP entry is not dynamic with an expiry.');
check(array_filter($arp['rows'], static fn($r) => $r['state'] === 'incomplete' && $r['mac'] === null) !== [], 'No incomplete ARP entry was read.');
check($arp['counts']['permanent'] >= 2 && $arp['counts']['dynamic'] >= 1 && $arp['counts']['incomplete'] >= 1, 'The ARP counts are wrong: ' . json_encode($arp['counts']));
check($plain('arp', ['state' => 'dynamic'])['matched'] === $arp['counts']['dynamic'] && $plain('arp', ['interface' => 'nope0'])['matched'] === 0,
	'ARP state or interface filtering failed.');
echo "ARP: " . $arp['total'] . " entries read natively, counts " . json_encode($arp['counts']) . ".\n";

$ndp = $plain('ndp', ['allRows' => 'true']);
$rows6 = $by($ndp);
check(($rows6[$static6]['state'] ?? '') === 'permanent' && $rows6[$static6]['mac'] === '02:00:00:00:00:60', 'The static NDP entry is not permanent.');
check(($rows6[$peer6]['state'] ?? '') === 'dynamic' && $rows6[$peer6]['expires'] > 0, 'The learned NDP entry is not dynamic with an expiry.');
$local = array_values(array_filter(array_keys($rows6), static fn($ip) => str_starts_with($ip, 'fe80:') && str_ends_with($ip, "%$device") && $rows6[$ip]['state'] === 'permanent'));
check($local !== [] && $rows6[$local[0]]['state'] === 'permanent', 'The scoped link-local entry was not read with its interface zone.');
check(($rows6[$peerLocal]['state'] ?? '') === 'dynamic' && str_ends_with($peerLocal, "%$device"), 'The peer link-local neighbor was not learned with its zone.');
echo "NDP: " . $ndp['total'] . " neighbors read natively, counts " . json_encode($ndp['counts']) . ", scoped entry {$local[0]}.\n";

// Sockets: open a listener in each family and find it by command, port and protocol.
$server4 = stream_socket_server('tcp://127.0.0.1:18080', $e, $m);
$server6 = stream_socket_server('tcp://[::1]:18080', $e, $m);
$udp4 = stream_socket_server('udp://127.0.0.1:18081', $e, $m, STREAM_SERVER_BIND);
check($server4 !== false && $server6 !== false && $udp4 !== false, 'The lab could not open its listeners.');
$client = stream_socket_client('tcp://127.0.0.1:18080', $e, $m);
$accepted = stream_socket_accept($server4, 2);
// Child processes (the sockstat run itself) inherit PHP's open sockets, so look at the rows owned by php.
$mine = static fn(array $read): array => array_values(array_filter($read['rows'], static fn($r) => $r['command'] === 'php'));
$listen4 = (new SocketTable())->read(SocketFilter::fromInput(['family' => 'ipv4', 'filter' => '127.0.0.1:18080', 'protocol' => 'tcp4']));
check(count($mine($listen4)) === 1 && $mine($listen4)[0]['foreign'] === '*:*' && $mine($listen4)[0]['user'] === 'root',
	'The IPv4 listener was not found: ' . json_encode($listen4['rows']));
$every4 = (new SocketTable())->read(SocketFilter::fromInput(['family' => 'ipv4', 'showAll' => 'true', 'filter' => '18080']));
$port = explode(':', stream_socket_get_name($client, false))[1];
check(count($mine($every4)) === 3 && count(array_filter($mine($every4), static fn($r) => $r['foreign'] === "127.0.0.1:$port")) === 1,
	'The established connection was not listed with showAll: ' . json_encode($every4['rows']));
check($listen4['total'] < $every4['total'] && count($mine((new SocketTable())
	->read(SocketFilter::fromInput(['family' => 'ipv4', 'filter' => '127.0.0.1:18081', 'protocol' => 'udp4'])))) === 1,
	'Listening and all-sockets views must differ; the UDP socket is missing.');
$listen6 = (new SocketTable())->read(SocketFilter::fromInput(['family' => 'ipv6', 'filter' => '18080']));
check(count($mine($listen6)) === 1 && $mine($listen6)[0]['proto'] === 'tcp6', 'The IPv6 listener was not found: ' . json_encode($listen6['rows']));
echo "Sockets: IPv4 listener {$mine($listen4)[0]['local']} (pid {$mine($listen4)[0]['pid']}), connection to port $port listed with showAll, IPv6 listener {$mine($listen6)[0]['local']}.
";
fclose($client);

// Write actions.
$directory = sys_get_temp_dir() . '/fs-neighbors-lab-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$store = new ConfigurationStore($directory);
$store->save('<freesense format="2.0"><system/></freesense>');
$allow = static fn(DOMDocument $doc): bool => true;
$commands = NeighborCommand::all();
try {
	$bad = 0;
	foreach ([['deleteArpEntry', '-a'], ['deleteArpEntry', "$peer4 -a"], ['deleteNdpEntry', '-a'], ['deleteArpEntry', $peer6], ['deleteNdpEntry', $peer4]] as [$id, $value]) {
		try {
			$commands[$id]->execute($store, ['ip' => $value], $allow);
		} catch (FormError $error) {
			$bad += $error->status === 422 ? 1 : 0;
		}
	}
	check($bad === 5 && $by($plain('arp'))[$peer4] ?? false, 'A rejected address changed the table.');
	$message = $commands['deleteArpEntry']->execute($store, ['ip' => $peer4], $allow)['message'];
	check($message === "The ARP entry for $peer4 was deleted." && !isset($by($plain('arp', ['allRows' => 'true']))[$peer4]), 'The dynamic ARP entry was not deleted.');
	check(isset($by($plain('arp', ['allRows' => 'true']))[$static4]), 'Another ARP entry disappeared.');
	try {
		$commands['deleteArpEntry']->execute($store, ['ip' => $peer4], $allow);
		throw new RuntimeException('Deleting a missing ARP entry succeeded.');
	} catch (FormError $error) {
		check($error->status === 404, 'A missing ARP entry must answer 404, got ' . $error->status . ' ' . $error->getMessage());
	}
	$commands['deleteNdpEntry']->execute($store, ['ip' => $peer6], $allow);
	check(!isset($by($plain('ndp', ['allRows' => 'true']))[$peer6]), 'The dynamic NDP entry was not deleted.');
	try {
		$commands['deleteNdpEntry']->execute($store, ['ip' => $peer6], $allow);
		throw new RuntimeException('Deleting a missing NDP entry succeeded.');
	} catch (FormError $error) {
		check($error->status === 404, 'A missing NDP entry must answer 404, got ' . $error->status . ' ' . $error->getMessage());
	}
	$commands['deleteNdpEntry']->execute($store, ['ip' => $static6], $allow);
	check(!isset($by($plain('ndp', ['allRows' => 'true']))[$static6]), 'The static NDP entry was not deleted.');
	$commands['deleteNdpEntry']->execute($store, ['ip' => $peerLocal], $allow);
	check(!isset($by($plain('ndp', ['allRows' => 'true']))[$peerLocal]), 'The scoped link-local NDP entry was not deleted.');
	try {
		$commands['deleteNdpEntry']->execute($store, ['ip' => $local[0]], $allow);
		throw new RuntimeException('The own link-local entry of the interface was deleted.');
	} catch (FormError $error) {
		check($error->status === 503 && isset($by($plain('ndp', ['allRows' => 'true']))[$local[0]]),
			'The kernel keeps the own link-local entry; the page must say so (got ' . $error->status . ').');
	}
	echo "Delete: dynamic ARP and NDP entries, a static NDP entry and a scoped link-local neighbor were removed, the interface's own link-local entry was refused by the kernel; missing entries answered 404; rejected addresses changed nothing.\n";

	$commands['clearArpTable']->execute($store, [], $allow);
	$after = $plain('arp', ['allRows' => 'true']);
	check($after['counts']['dynamic'] === 0 && $after['counts']['incomplete'] === 0, 'Clearing the ARP table left dynamic entries: ' . json_encode($after['counts']));
	echo "Clear ARP: dynamic and incomplete entries gone, permanent kept: " . json_encode($after['counts']) . ".\n";
	native('/sbin/ping', '-c', '1', '-t', '1', $peer4);
	check($plain('arp', ['allRows' => 'true'])['total'] > $after['total'], 'The entry was not learned again after the clear.');
	$commands['clearNdpTable']->execute($store, [], $allow);
	$after = $plain('ndp', ['allRows' => 'true']);
	check($after['counts']['dynamic'] === 0, 'Clearing the NDP table left dynamic entries.');
	echo "Clear NDP: " . json_encode($after['counts']) . ".\n";
} finally {
	array_map('unlink', glob("$directory/*") ?: []);
	@rmdir($directory);
}
echo "Native neighbor and socket checks passed.\n";
