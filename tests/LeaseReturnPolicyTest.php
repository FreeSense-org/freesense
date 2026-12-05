<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Interfaces\WanLease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkReturn(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function refuseReturn(callable $operation): void {
	try {
		$operation();
	} catch (DomainException | InvalidArgumentException) {
		return;
	}
	throw new RuntimeException('Expected a refused DHCP WAN return path.');
}

function observedReturn(string $device = 'em1', string $host = '198.51.100.10', int $prefix = 24,
	string $gateway = '198.51.100.1', int $deadline = 4102444800): WanLease {
	$when = gmdate('w Y/m/d H:i:s', $deadline);
	$mask = long2ip(-1 << (32 - $prefix));
	$text = "lease {\n  interface \"$device\";\n  fixed-address $host;\n  option subnet-mask $mask;\n  option routers $gateway;\n  expire $when;\n}\n";
	return WanLease::observation($text, $device, $host, $prefix, $gateway, 0) ?? throw new RuntimeException('Invalid lease fixture.');
}

$dhcp = '<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>';
$staticWan = '<ipaddr>198.51.100.10</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4>';
$xml = '<freesense format="2.0"><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. "<wan><enable/><if>em1</if>$dhcp</wan><opt1><enable/><if>em2</if></opt1></interfaces></freesense>";
$doc = ConfigurationDocument::parse($xml);
$lease = observedReturn();
$never = static fn() => throw new RuntimeException('Unrelated permission queried a WAN lease.');
$root = sys_get_temp_dir() . '/fs12-return-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
	$store = new ConfigurationStore($root);
	$policy = new StoredPolicy($store);
	$store->save($xml);
	$historical = SavedCandidate::fromDocument($doc, observe: $never);
	checkReturn($historical->leaseTuple === null && $historical->leaseLabel === null && !$historical->leaseClosed
		&& $historical->closedLeasePolicy() === $historical && !array_key_exists('lease', $historical->input()), 'Historical empty generation changed.');
	$choices = IngressLinks::choices($doc);
	checkReturn($choices['dynamicReturnRoles'] === ['wan'] && in_array('wan', $choices['ingressPassRoles']['inet'], true), 'Managed DHCP WAN draft unavailable.');
	foreach ([str_replace('<upstream4>dhcp</upstream4>', '', $xml), str_replace('>dhcp</upstream4>', '>198.51.100.1</upstream4>', $xml),
		str_replace('<if>em2</if>', '<if>em1</if>', $xml), str_replace('<wan><enable/>', '<wan><disabled/>', $xml),
		str_replace('</interfaces>', '</interfaces><gateways><defaultgw4>other</defaultgw4></gateways>', $xml)] as $unsupported) {
		$invalid = ConfigurationDocument::parse($unsupported);
		checkReturn(IngressLinks::managedDhcpWan($invalid) === null && IngressLinks::choices($invalid)['dynamicReturnRoles'] === [], 'Unavailable WAN marked eligible.');
	}
	$base = ['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any'];
	$wan = ['interface' => 'wan'] + $base;
	$local = ['traffic' => 'local-in','interface' => 'lan','source' => 'link','destination' => '224.0.0.251',
		'protocol' => 'udp','destination_port' => 5353] + $base;
	$rows = [['action' => 'block', 'interface' => 'wan', 'source' => '@Early'] + $base,
		['protocol' => 'tcp/udp', 'destination_port' => 7010, 'destination_port_end' => 7012, 'log' => true] + $wan,
		$local, ['interface' => 'opt1'] + $base, ['family' => 'inet6'] + $wan, $wan];
	AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], 'Early', ['198.51.100.25']);
	$store->save($doc->saveXML());
	$saved = $policy->replace($policy->read()['revision'], $rows);
	checkReturn(count($saved['rules']) === 6, 'The draft could not be saved before lease acquisition.');
	$doc = $store->document();
	refuseReturn(fn() => SavedCandidate::fromDocument($doc, observe: static fn() => null));
	refuseReturn(fn() => SavedCandidate::fromDocument($doc, lease: observedReturn(device: 'em2')));
	refuseReturn(fn() => SavedCandidate::fromDocument($doc, lease: observedReturn(deadline: time() - 60)));
	$reads = 0;
	$open = SavedCandidate::fromDocument($doc, observe: static function (DOMDocument $actual) use ($doc, &$reads, $lease): WanLease {
		checkReturn($actual === $doc, 'Observed a different configuration generation.');
		++$reads;
		return $lease;
	});
	checkReturn($reads === 1 && $open->leaseTuple === ['device' => 'em1', 'address' => '198.51.100.10', 'prefix' => 24, 'gateway' => '198.51.100.1']
		&& preg_match('/\Afs12_lease_[0-9a-f]{32}\z/', $open->leaseLabel) === 1 && !$open->leaseClosed, 'Incomplete observed lease generation.');
	$label = $open->leaseLabel;
	$tag = 'FS_LEASE_' . substr($label, strlen('fs12_lease_'));
	$other = ['pass out quick inet all tagged FS_OPT1_PASS keep state (floating)',
		'pass out quick inet6 all tagged FS_WAN_PASS keep state (floating)', 'from (em1) port 68 to any port 67 keep state (if-bound)',
		'to 224.0.0.251 port 5353'];
	$stable = $open->closedLeasePolicy();
	foreach ($other as $line) {
		checkReturn(str_contains($open->text, $line) && str_contains($stable->text, $line), "Independent rule changed: $line");
	}
	checkReturn(substr_count($open->text, 'reply-to (em1 198.51.100.1)') === 3
		&& substr_count($open->text, " label \"$label\"") === 4
		&& str_contains($open->text, "pass out quick inet all tagged $tag keep state (floating) label \"$label\""), 'Wrong lease-only state ownership.');
	checkReturn($stable->closedLeasePolicy() === $stable && $stable->leaseClosed && $stable->leaseLabel === $label
		&& $stable->leaseTuple === $open->leaseTuple && !str_contains($stable->text, $tag) && !str_contains($stable->text, 'reply-to')
		&& !str_contains($stable->text, " label \"$label\"") && substr_count($stable->text, " label \"closed_$label\"") === 3,
		'Withdrawal retained state creation or forgot a matched permission.');
	checkReturn(array_column($stable->rules, 'action') === ['block','block','pass','pass','pass','block'], 'Dependent consumers saw an open rule during withdrawal.');
	$block = "block drop in log quick on em1 inet proto tcp from any to any port 7010:7012 label \"closed_$label\"";
	checkReturn(str_contains($stable->text, $block . "\n" . str_replace('proto tcp', 'proto udp', $block))
		&& strpos($stable->text, $block) < strpos($stable->text, 'to 224.0.0.251'), 'Closed selectors, logging, protocol expansion or order changed.');
	foreach ([$open, $stable] as $candidate) {
		$replay = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
		checkReturn($replay->input() === $candidate->input() && $replay->text === $candidate->text && $replay->rules === $candidate->rules,
			'Confirmed lease policy did not recover byte-for-byte.');
		$candidate->requireAssignments($doc);
		foreach ([str_replace('<if>em1</if>', '<if>em5</if>', $xml), str_replace($dhcp, $staticWan, $xml),
			str_replace($dhcp, '', $xml), str_replace('<wan><enable/>', '<wan><disabled/>', $xml)] as $drift) {
			refuseReturn(fn() => $candidate->requireAssignments(ConfigurationDocument::parse($drift)));
		}
	}
	$renewal = observedReturn(deadline: $lease->expiresAt + 7200);
	$renewed = SavedCandidate::fromDocument($doc, lease: $renewal, observe: $never);
	checkReturn($open->matchesLease($renewal) && $renewed->input() === $open->input() && $renewed->text === $open->text
		&& !$open->matchesLease(null) && !$open->matchesLease(observedReturn(deadline: time() - 60)), 'Renewal or expiry changed the wrong generation.');
	foreach ([observedReturn(host: '198.51.100.11'), observedReturn(prefix: 25), observedReturn(gateway: '198.51.100.2')] as $different) {
		$next = SavedCandidate::fromDocument($doc, lease: $different);
		checkReturn(!$open->matchesLease($different) && $next->leaseLabel !== $label && $next->closedLeasePolicy()->text !== $stable->text,
			'Changed lease path reused a reviewed generation.');
	}
	$raw = SavedCandidate::previewRules($doc, $open->rules, static fn() => $lease);
	checkReturn(str_contains($raw, " label \"$label\"") && str_contains($raw, 'reply-to (em1 198.51.100.1)'), 'Raw preview did not use the saved WAN return path.');
	refuseReturn(fn() => SavedCandidate::previewRules($doc, $open->rules, static fn() => null));
	$input = $open->input();
	$restore = fn(array $data) => SavedCandidate::fromInput($open->ruleRevision, $open->natRevision, $data);
	foreach ([['device' => 'em2'], ['prefix' => '24'], ['prefix' => 32], ['address' => '0.0.0.0'], ['gateway' => '198.51.100.255'],
		['address' => '169.254.1.2', 'gateway' => '169.254.1.1'], ['gateway' => '203.0.113.1'], ['expires' => time() + 60]] as $field) {
		refuseReturn(fn() => $restore(array_replace($input, ['lease' => array_replace($open->leaseTuple, $field)])));
	}
	foreach ([['lease' => null], ['lease_closed' => false], ['dhcp' => 'em2'],
		['ingress' => array_replace($input['ingress'], ['wan' => ['device' => 'em1', 'inet' => '198.51.100.1']])]] as $change) {
		refuseReturn(fn() => $restore(array_replace($input, $change)));
	}
	refuseReturn(fn() => $restore(array_diff_key($input, ['lease' => true])));
	refuseReturn(fn() => $restore($historical->input() + ['lease' => $open->leaseTuple]));
	refuseReturn(fn() => $restore($historical->input() + ['lease_closed' => true]));
	AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], 'Early', ['198.51.100.26']);
	$aliasesChanged = SavedCandidate::fromDocument($doc, lease: $lease);
	checkReturn($aliasesChanged->ruleRevision === $open->ruleRevision && $aliasesChanged->leaseLabel !== $label, 'Earlier-block alias change retained dependent states.');
	$rows[1]['enabled'] = false;
	$new = $policy->replace($saved['revision'], $rows);
	checkReturn(SavedCandidate::fromDocument($store->document(), lease: $lease)->leaseLabel !== $label, 'Policy edit reused old lease state ownership.');
	$rows[5]['enabled'] = false;
	$policy->replace($new['revision'], $rows);
	$independent = SavedCandidate::fromDocument($store->document(), observe: $never);
	checkReturn($independent->leaseTuple === null && $independent->closedLeasePolicy() === $independent, 'Disabled or IPv6 WAN rule required a lease.');
	$dual = ['family' => 'inet46'] + $wan;
	$policy->replace($policy->read()['revision'], [['family' => 'inet46'] + $base, $dual, $wan]);
	$doc = $store->document();
	$both = SavedCandidate::fromDocument($doc, lease: $lease);
	$closed = $both->closedLeasePolicy();
	checkReturn(array_column($closed->rules, 'action') === ['pass', 'block', 'pass', 'block']
		&& array_map(static fn(array $row): string => $row['family'] ?? 'inet', $closed->rules) === ['inet46', 'inet', 'inet6', 'inet'],
		'Withdrawal closed the wrong half or shifted later records.');
	$replay = SavedCandidate::fromInput($closed->ruleRevision, $closed->natRevision, $closed->input());
	checkReturn($replay->text === $closed->text && $replay->rules === $closed->rules && $replay->input() === $closed->input(),
		'The dual WAN withdrawal changed during replay.');
	checkReturn(str_contains(SavedCandidate::previewRules($doc, $both->rules, static fn() => $lease), $both->leaseLabel),
		'The preview changed the approved lease label for a dual rule.');
	echo "Managed WAN drafts, observed return generation, selective closure, idempotent renewal and immutable reconstruction passed.\n";
} finally {
	foreach (array_diff(scandir($root), ['.', '..']) as $file) {
		unlink($root . '/' . $file);
	}
	rmdir($root);
}
