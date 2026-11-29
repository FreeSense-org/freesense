<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Services > DHCP Relay and DHCPv6 Relay: pinned dhcrelay/dhcrelay6 storage, validation, the central server/relay exclusion and
 * the dhcrelay argument vectors of pinned services_dhcrelay_configure()/services_dhcrelay6_configure(). */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\Relay;
use FreeSense\Dhcp\RelaySettings;
use FreeSense\Dhcp\ServerRelayExclusion;
use FreeSense\Http\FormInput;
use FreeSense\Http\Dhcp\RelayForm;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function relayCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function relayRefused(string $field, Closure $run): void {
	try {
		$run();
	} catch (InvalidField $error) {
		relayCheck($error->field === $field, "Expected $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Accepted an invalid $field.");
}

$interfaces = '<interfaces><lan><enable/><if>em0</if><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	. '<opt1><enable/><if>em2</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></wan></interfaces>';
$other = '<filter><rule><descr>x</descr></rule></filter>';
$xml = static fn(string $extra = '') => '<freesense format="2.0">' . $interfaces . $extra . $other . '</freesense>';
$doc = ConfigurationDocument::parse($xml());
relayCheck(array_keys(RelaySettings::interfaces($doc, 4)) === ['lan', 'opt1', 'wan'] && array_keys(RelaySettings::interfaces($doc, 6)) === ['lan'],
	'Downstream choices are the interfaces with an address of the family (pinned: WAN included).');
$state = RelaySettings::read($doc, 4);
relayCheck(!$state['enabled'] && $state['carpStatusVip'] === 'none' && $state['servers'] === [], 'Defaults of an absent section.');
$values = static fn(array $over = []) => $over + ['enabled' => true, 'interfaces' => ['lan'], 'agentOption' => true, 'servers' => ['198.51.100.10'], 'carpStatusVip' => 'none'];
relayRefused('interfaces', fn() => RelaySettings::replace(ConfigurationDocument::parse($xml()), 4, ['revision' => $state['revision']] + $values(['interfaces' => []])));
relayRefused('interfaces', fn() => RelaySettings::replace(ConfigurationDocument::parse($xml()), 4, ['revision' => $state['revision']] + $values(['interfaces' => ['opt7']])));
relayRefused('servers', fn() => RelaySettings::replace(ConfigurationDocument::parse($xml()), 4, ['revision' => $state['revision']] + $values(['servers' => []])));
relayRefused('servers', fn() => RelaySettings::replace(ConfigurationDocument::parse($xml()), 4, ['revision' => $state['revision']] + $values(['servers' => ['2001:db8::1']])));
relayRefused('carpStatusVip', fn() => RelaySettings::replace(ConfigurationDocument::parse($xml()), 4,
	['revision' => $state['revision']] + $values(['carpStatusVip' => 'lan_vip1'])));
$server = ConfigurationDocument::parse($xml('<dhcpd><lan><enable/><range><from>192.0.2.10</from><to>192.0.2.20</to></range></lan></dhcpd>'));
relayRefused('enabled', fn() => RelaySettings::replace($server, 4, ['revision' => RelaySettings::read($server, 4)['revision']] + $values()));
// Disabled relay settings can still be saved while the server runs (pinned: the checkbox is disabled, the rest saves).
RelaySettings::replace($server, 4, ['revision' => RelaySettings::read($server, 4)['revision']] + $values(['enabled' => false]));

$saved = ConfigurationDocument::parse($xml());
$before = $saved->saveXML($saved->getElementsByTagName('filter')->item(0)) . $saved->saveXML($saved->getElementsByTagName('interfaces')->item(0));
$after = RelaySettings::replace($saved, 4, ['revision' => $state['revision']] + $values(['interfaces' => ['lan', 'opt1'], 'servers' => ['198.51.100.10', '203.0.113.5']]));
relayCheck(
	str_contains($saved->saveXML(),
	'<dhcrelay><enable/><interface>lan,opt1</interface><agentoption/><server>198.51.100.10,203.0.113.5</server><carpstatusvip>none</carpstatusvip></dhcrelay>'),
	'Pinned dhcrelay element names and comma lists: ' . $saved->saveXML());
relayCheck($saved->saveXML($saved->getElementsByTagName('filter')->item(0)) . $saved->saveXML($saved->getElementsByTagName('interfaces')->item(0)) === $before,
	'Unrelated sections changed.');
relayCheck($after['enabled'] && $after['interfaces'] === ['lan', 'opt1'], 'The saved relay reads back.');
relayCheck(ServerRelayExclusion::relayEnabled($saved, 4) && !ServerRelayExclusion::relayEnabled($saved, 6), 'Families are independent.');
relayRefused('enabled', fn() => ServerRelayExclusion::requireNoRelay($saved, 4));
// The LAN DHCP form (v4 server) is guarded by the same owner.
relayRefused('enabled', fn() => FreeSense\Dhcp\ScopeSettings::replace($saved, 'lan', ['revision' => FreeSense\Dhcp\ScopeSettings::draft($saved, 'lan')['revision'], 'enabled' => true,
	'from' => '192.0.2.10', 'to' => '192.0.2.20', 'routerMode' => 'auto', 'defaultLease' => 7200, 'maxLease' => 86400]));
$six = ConfigurationDocument::parse($xml());
RelaySettings::replace($six, 6, ['revision' => RelaySettings::read($six, 6)['revision']] + $values(['servers' => ['2001:db8:9::1']]));
relayCheck(str_contains($six->saveXML(), '<dhcrelay6><enable/><interface>lan</interface><agentoption/><server>2001:db8:9::1</server>'), 'dhcrelay6 element.');

// Argument vectors.
$pid = '/var/run/freesense-dhcrelay4/dhcrelay.pid';
relayCheck(Relay::arguments(4, ['em0', 'em2'], ['203.0.113.5' => 'em1'], true, $pid)
	=== ['-d', '-pf', $pid, '-id', 'em0', '-id', 'em2', '-iu', 'em1', '-a', '-m', 'replace', '203.0.113.5'], 'Downstream and upstream interfaces.');
relayCheck(Relay::arguments(4, ['em0', 'em2'], ['198.51.100.10' => 'em2', '203.0.113.5' => null], false, $pid)
	=== ['-d', '-pf', $pid, '-id', 'em0', '-i', 'em2', '198.51.100.10', '203.0.113.5'], 'A server on a downstream subnet makes a dual-role interface.');
relayCheck(Relay::arguments(6, ['em0'], ['2001:db8:9::1' => 'em1', '2001:db8:8::1' => null], false, '/p') === ['-6', '-d', '-pf', '/p', '-l', 'em0', '-u', '2001:db8:9::1%em1'],
	'DHCPv6 relay uses -l and server%interface; servers without an interface are skipped like the pinned code.');
foreach ([[4, [], ['203.0.113.5' => 'em1']], [4, ['em0'], ['203.0.113.5' => null]], [6, ['em0'], ['2001:db8::1' => null]]] as [$family, $down, $servers]) {
	try {
		Relay::arguments($family, $down, $servers, false, '/p');
		throw new LogicException('A relay without both directions was accepted.');
	} catch (RuntimeException) {
	}
}
foreach ([...RelayForm::cases(), ...\FreeSense\Http\Dhcp\Relay6Form::cases()] as $form) {
	relayCheck(FormInput::limits($form->schema($saved))[0] > 0 && FormInput::limits($form->schema())[0] > 0, 'Relay schema ' . $form->value);
}
echo "DhcpRelayTest passed\n";
