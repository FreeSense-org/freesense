<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Diagnostics\NativeStateRecord;
use FreeSense\Firewall\Diagnostics\StateFilter;
use FreeSense\Firewall\Diagnostics\StateTable;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakePfFacts.php';
require_once __DIR__ . '/PfTextFixture.php';

function checkState(bool $valid, string $message): void {
	if (!$valid) {
		throw new RuntimeException($message);
	}
}

function stateFailure(callable $fn, string $expected = RuntimeException::class): void {
	try {
		$fn();
	} catch (Throwable $failure) {
		if ($failure instanceof $expected) {
			return;
		}
		throw $failure;
	}
	throw new RuntimeException('Expected state read refusal.');
}

// Synthetic records reproduce the complete verbose record boundaries measured on the amd64 appliance;
// PfTextFixture turns them into the rows the helper returns.
function stateRecord(string $header, string $rule = '7', ?string $origif = 'em1', string $counter = '18446744073709551615'): string {
	$sequence = str_contains($header, ' tcp ') ? "   [123 + 456] wscale 8  [321 + 654] wscale 8\n" : '';
	return $header . "\n" . $sequence . "   age 00:02:40, expires in 24:00:01, 4:2 pkts, $counter:147 bytes, anchor 3"
		. ($rule === '' ? '' : ", rule $rule") . ", log\n   id: 1111111111111111 creatorid: 22222222\n"
		. ($origif === null ? '' : "   origif: $origif\n") . "   rule: pass in quick inet from any to any keep state\n";
}

$tcp = stateRecord('all tcp 192.0.2.2:30400 (198.51.100.1:20400) <- 198.51.100.2:40400       ESTABLISHED:ESTABLISHED');
$snat = stateRecord('all udp 198.51.100.1:52664 (192.0.2.2:777) -> 198.51.100.2:30402       MULTIPLE:SINGLE', '9');
$v6 = stateRecord('em2 udp 2001:db8:2::2[30401] <- 2001:db8:1::2[40402]       SINGLE:MULTIPLE', '0', null);
$icmp = stateRecord('em2 ipv6-icmp 2001:db8:2::2 <- 2001:db8:1::2       0:0', '', null);
$facts = new FakePfFacts();

try {
	$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em1</if></lan><wan><enable/><if>em0</if></wan>'
		. '<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr></opt1><opt2><if>em3</if></opt2></interfaces></freesense>';
	$roles = StateFilter::interfaces(ConfigurationDocument::parse($xml));
	checkState($roles === ['floating'=>'all','lan'=>'em1','wan'=>'em0','opt1'=>'em2'], 'Diagnostics includes enabled independently owned roles.');
	foreach ([['limit'=>0], ['limit'=>501], ['limit'=>null], ['limit'=>'1e2'], ['ruleid'=>'4294967296'],
		['ruleid'=>'1,1'], ['ruleid'=>'1,,2'], ['ruleid'=>'01'], ['ruleid'=>implode(',', range(0,50))],
		['filter'=>str_repeat('a',101)], ['filter'=>"a\r\nb"], ['filter'=>"a\u{202e}b"], ['filter'=>"\xff"], ['filter'=>[]],
		['interface'=>'em2'], ['interface'=>'opt2'], ['interface'=>'floating','ruleid'=>'7']] as $bad) {
		stateFailure(fn () => StateFilter::fromInput($bad, $roles), InvalidField::class);
	}
	$facts->states = PfTextFixture::states($tcp . $snat . $v6 . $icmp);
	$table = new StateTable(facts: $facts);
	$read = fn (array $query = []): array => $table->read(StateFilter::fromInput($query, $roles));
	$all = $read();
	checkState($all['shown'] === 4 && $all['total'] === 4 && $all['matched'] === 4 && $all['interfaces'] === 2
		&& $all['established'] === 1 && $all['reasons'] === [], 'Unexpected state summary.');
	[$in,$out,$ipv6,$echo] = $all['rows'];
	checkState($in['source'] === '198.51.100.2:40400' && $in['destination'] === '192.0.2.2:30400'
		&& $in['original_destination'] === '198.51.100.1:20400' && $in['original_source'] === null && $in['direction'] === 'in'
		&& $in['bytes_in'] === '18446744073709551615' && $in['packets_in'] === '4' && $in['packets_out'] === '2', 'Unexpected redirect or counters.');
	checkState($out['source'] === '198.51.100.1:52664' && $out['original_source'] === '192.0.2.2:777' && $out['direction'] === 'out',
		'Unexpected outbound NAT.');
	checkState($ipv6['source'] === '[2001:db8:1::2]:40402' && $ipv6['family'] === 'inet6' && $ipv6['rule'] === 0 && $echo['rule'] === null
		&& $echo['source'] === '2001:db8:1::2' && $ipv6['original_interface'] === null, 'Unexpected IPv6 or missing native rule.');
	checkState(!str_contains(json_encode($all), 'creatorid') && !str_contains(json_encode($all), 'keep state'), 'Private native metadata escaped projection.');
	foreach ([['filter'=>'198.51.100.1:20400'],['filter'=>'ESTablIshED'],['ruleid'=>'7,4294967295']] as $query) {
		checkState($read($query)['rows'] === [$in], 'Search failed to find the displayed or original endpoint, state or rule.');
	}
	checkState($read(['interface'=>'floating'])['rows'] === [$in,$out] && $read(['interface'=>'lan'])['shown'] === 0
		&& $read(['interface'=>'opt1','filter'=>'IPv6'])['rows'] === [$ipv6,$echo], 'Floating and bound interface lookups differ from the native binding.');
	checkState($read(['filter'=>'.*'])['shown'] === 0, 'Query text must stay literal.');
	$capped = $read(['limit'=>'1']);
	checkState($capped['rows'] === [$in] && $capped['matched'] === 4 && $capped['total'] === 4 && $capped['reasons'] === ['rows'], 'Display cap corrupted complete counts.');
	$filter = StateFilter::fromInput([]);
	$scan = (new StateTable(maxRecords: 2, facts: $facts))->read($filter);
	checkState($scan['rows'] === [$in,$out] && $scan['matched'] === null && $scan['total'] === null && $scan['reasons'] === ['records'], 'Record cap lost complete rows.');
	checkState(end($facts->asked) === 'pfStates:2', 'The record cap must be asked of the helper.');
	$size = (new StateTable(maxResponse: 600, facts: $facts))->read($filter);
	checkState(strlen(json_encode($size)) <= 600 && $size['matched'] === 4 && $size['reasons'] === ['response'], 'JSON byte budget exceeded.');
	// A zero echo identifier is absent from pfctl's address field. The peer still received a reply.
	$facts->states = PfTextFixture::states(stateRecord('all icmp 192.0.2.1:8 <- 192.0.2.2       0:0', '1', 'tun1'));
	$zeroEcho = $read(['filter'=>'icmp'])['rows'];
	checkState(count($zeroEcho) === 1 && $zeroEcho[0]['source'] === '192.0.2.2'
		&& $zeroEcho[0]['destination'] === '192.0.2.1:8' && $zeroEcho[0]['state'] === '0:0',
		'An echo state with a zero identifier must preserve both native endpoints.');
	// Exactly the cap is complete; the helper reports nothing beyond it.
	$facts->states = PfTextFixture::states($tcp);
	$exact = (new StateTable(maxRecords: 1, facts: $facts))->read($filter);
	checkState($exact['total'] === 1 && !$exact['truncated'], 'Exact bounds are complete.');
	$facts->states = [];
	checkState($read()['total'] === 0, 'An empty state table was not recognized.');
	// Unreadable rows refuse the whole read.
	$good = PfTextFixture::states($tcp)[0];
	$unreadable = [array_diff_key($good, ['wire' => 1]), ['bytes' => ['18446744073709551616', '1']] + $good, ['wire' => ['address0' => 'hostname'] + $good['wire']] + $good,
		['direction' => 'sideways'] + $good, ['packets' => [1]] + $good, ['family' => 'inet6'] + $good, ['interface' => 'em 0'] + $good];
	foreach ($unreadable as $bad) {
		$facts->states = [$bad];
		stateFailure(fn () => $read());
	}
	$facts->states = [$good];
	$facts->fail = true;
	stateFailure(fn () => $read());
	checkState(NativeStateRecord::fromFact(['rule' => 5] + $good)['rule'] === 5 && NativeStateRecord::fromFact(['rule' => 4294967295] + $good)['rule'] === null,
		'A state without a rule must have no rule number.');
	// Inbound states print the peer levels swapped, as pfctl does.
	$tcpIn = ['protocol' => 6, 'direction' => 'in', 'source_state' => 4, 'destination_state' => 3] + $good;
	checkState(NativeStateRecord::fromFact($tcpIn)['state'] === 'SYN_RCVD:ESTABLISHED', 'TCP state names differ.');
	checkState(NativeStateRecord::fromFact(['source_state' => 11] + $good)['state'] === 'PROXY:SRC'
		&& NativeStateRecord::fromFact(['source_state' => 13] + $good)['state'] === '<BAD STATE LEVELS 4:13>', 'Proxy or bad state levels differ.');
} finally {
	// Nothing to clean: the states are synthetic rows.
}
echo "State table passed translated tuples, floating and bound interfaces, unsigned counters, filters, exact caps and refused rows.\n";
