<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\FormInput;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Network\VirtualIp\ProxyArp;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\CommandOutput;
use FreeSense\System\ProgramAvailability;
use FreeSense\Validation\InvalidField;

/* Firewall > Virtual IPs: the pinned Proxy ARP and Other types (coordinator decision 2026-11-27) and the choparp owner. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function parpCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function parpRefused(callable $run, string $field, string $text): void {
	try {
		$run();
	} catch (InvalidField $error) {
		parpCheck($error->field === $field && str_contains($error->getMessage(), $text), "Wrong refusal {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected refusal of $field.");
}

$links = '<interfaces><wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.2</upstream4></wan>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>';
$doc = ConfigurationDocument::parse('<freesense format="2.0">' . $links . '</freesense>');
$id = static fn(string $c): string => str_repeat($c, 32);

// ---- Types and validation (pinned saveVIP) ------------------------------------------------------------------------------------
$alias = ['id' => $id('a'), 'role' => 'lan', 'address' => '192.0.2.20'];
parpCheck(VirtualIp::fromFields($alias + ['mode' => 'ipalias', 'type' => 'single'])->fields() === $alias, 'An IP Alias keeps the 2.0 fields.');
parpRefused(static fn() => VirtualIp::fromFields($alias + ['type' => 'network']), 'type', 'single address');
$single = VirtualIp::fromFields(['id' => $id('b'), 'role' => 'wan', 'address' => '203.0.113.7', 'mode' => 'proxyarp', 'type' => 'single']);
parpCheck($single->cidr() === '203.0.113.7/32' && $single->fields() === ['id' => $id('b'), 'role' => 'wan', 'address' => '203.0.113.7',
	'mode' => 'proxyarp', 'type' => 'single'], 'Proxy ARP single.');
$net = VirtualIp::fromFields(['id' => $id('c'), 'role' => 'wan', 'address' => '203.0.113.32', 'mode' => 'proxyarp', 'type' => 'network',
	'subnet_bits' => '28', 'noexpand' => true]);
parpCheck($net->cidr() === '203.0.113.32/28' && $net->fields()['noexpand'] === 'yes' && $net->fields()['subnet_bits'] === '28', 'Proxy ARP network with noexpand.');
parpCheck(VirtualIp::fromFields($net->fields())->fields() === $net->fields(), 'The stored record reads back unchanged ("yes" noexpand).');
parpRefused(static fn() => VirtualIp::fromFields(['id' => $id('d'), 'role' => 'wan', 'address' => '2001:db8::1', 'mode' => 'proxyarp']), 'address', 'Only IPv4');
parpRefused(static fn() => VirtualIp::fromFields(['id' => $id('d'), 'role' => 'wan', 'address' => '203.0.113.33', 'mode' => 'proxyarp',
	'type' => 'network', 'subnet_bits' => '28']), 'address', 'network address');
parpRefused(static fn() => VirtualIp::fromFields(['id' => $id('d'), 'role' => 'wan', 'address' => '203.0.113.0', 'mode' => 'proxyarp',
	'type' => 'network', 'subnet_bits' => '33']), 'subnet_bits', '1 to 32');
parpRefused(static fn() => VirtualIp::fromFields(['id' => $id('d'), 'role' => 'wan', 'address' => 'x', 'mode' => 'other']), 'address', 'valid IP');
parpRefused(static fn() => VirtualIp::fromFields(['id' => $id('d'), 'role' => 'wan', 'address' => '203.0.113.9', 'mode' => 'carp']), 'vhid', 'between 1 and 255');
$other = VirtualIp::fromFields(['id' => $id('e'), 'role' => 'lan', 'address' => '2001:db8:9::', 'mode' => 'other', 'type' => 'network', 'subnet_bits' => 48]);
parpCheck($other->cidr() === '2001:db8:9::/48', 'Other accepts an IPv6 network.');

// ---- Storage, bindings and the choparp plan -----------------------------------------------------------------------------------
$state = VirtualIps::replace($doc, VirtualIps::draft($doc)['revision'], [$alias, $single->fields(), $net->fields(), $other->fields(),
	['id' => $id('f'), 'role' => 'lan', 'address' => '192.0.2.128', 'mode' => 'proxyarp', 'type' => 'network', 'subnet_bits' => '25']]);
parpCheck(count($state['addresses']) === 5, 'Five rows stored.');
parpCheck(array_keys(VirtualIps::approvedLinks($doc, $state['addresses'])) === [$id('a')], 'Only the IP Alias is configured on an interface.');
parpCheck(array_keys(VirtualIps::choices($doc)) === [$id('a')], 'Only IP Aliases are local addresses for DHCP and NAT checks.');
parpCheck(VirtualIps::proxyArp($doc) === ['em0' => ['192.0.2.128/25'], 'em1' => ['203.0.113.7/32', '203.0.113.32/28']],
	'choparp plan per device: ' . json_encode(VirtualIps::proxyArp($doc)));
$xml = $doc->saveXML();
parpCheck(str_contains($xml, '<virtualip><vip><mode>ipalias</mode><interface>lan</interface>') && str_contains($xml, '<mode>proxyarp</mode>'
	. '<interface>wan</interface><noexpand>yes</noexpand><uniqid>' . $id('c') . '</uniqid><type>network</type><subnet_bits>28</subnet_bits>'
	. '<subnet>203.0.113.32</subnet>'), 'Stored in the 1.2 element shape: ' . $xml);

// ---- choparp owner ---------------------------------------------------------------------------------------------------------
parpCheck(ProxyArp::argv('em1', ['203.0.113.7/32']) === ['/usr/local/sbin/choparp', '-p', '/var/run/choparp_em1.pid', 'em1', 'auto', '203.0.113.7/32'], 'Pinned argv.');
foreach ([['em1;x', ['192.0.2.1/32']], ['em1', []], ['em1', ['192.0.2.1/33']], ['em1', ['2001:db8::1/64']]] as [$device, $blocks]) {
	try {
		ProxyArp::argv($device, $blocks);
		parpCheck(false, 'Unsafe argv accepted.');
	} catch (InvalidArgumentException) {
	}
}
$root = sys_get_temp_dir() . '/parp-' . bin2hex(random_bytes(6));
mkdir($root . '/var/run', 0700, true);
$processes = [];
$calls = [];
$signals = [];
$installed = new ProgramAvailability(static fn(): bool => true);
$service = static function (?ProgramAvailability $programs = null) use (&$processes, &$calls, &$signals, $root, $installed): ProxyArp {
	return new ProxyArp(static function (array $argv) use (&$calls): CommandOutput {
		$calls[] = $argv;
		return new CommandOutput(0, '');
	}, $root, static fn(int $pid): ?array => $processes[$pid] ?? null, static function (int $pid) use (&$signals, &$processes): bool {
		$signals[] = $pid;
		unset($processes[$pid]);
		return true;
	}, $programs ?? $installed);
};
$plan = VirtualIps::proxyArp($doc);
$result = $service()->reconcile($plan);
parpCheck($result === ['running' => ['em0', 'em1'], 'stopped' => [], 'missing' => false]
	&& $calls === [['/usr/sbin/daemon', '-f', ...ProxyArp::argv('em0', ['192.0.2.128/25'])],
		['/usr/sbin/daemon', '-f', ...ProxyArp::argv('em1', ['203.0.113.7/32', '203.0.113.32/28'])]],
	'Start one choparp per device: ' . json_encode($calls));
// Pretend both run: em0 unchanged, em1 with an old list, plus a foreign process behind a stale em2 pid file.
file_put_contents($root . '/var/run/choparp_em0.pid', "101\n");
file_put_contents($root . '/var/run/choparp_em1.pid', "102\n");
file_put_contents($root . '/var/run/choparp_em2.pid', "103\n");
$processes = [101 => ProxyArp::argv('em0', ['192.0.2.128/25']), 102 => ProxyArp::argv('em1', ['203.0.113.7/32']), 103 => ['/bin/sh', 'unrelated']];
$calls = [];
$result = $service()->reconcile($plan);
parpCheck($signals === [102] && $result['stopped'] === ['em1'] && count($calls) === 1 && end($calls[0]) === '203.0.113.32/28' && isset($processes[103]),
	'Only the changed instance restarts; a foreign process is never signalled: ' . json_encode([$signals, $result, $calls]));
// Removing every Proxy ARP row stops our instances; without choparp nothing starts and the page is told.
$processes[101] = ProxyArp::argv('em0', ['192.0.2.128/25']);
$signals = [];
$calls = [];
$result = $service()->reconcile([]);
parpCheck($signals === [101] && $calls === [] && $result['missing'] === false, 'An empty plan stops the owned instances.');
$result = $service(new ProgramAvailability(static fn(): bool => false))->reconcile($plan);
parpCheck($result === ['running' => [], 'stopped' => [], 'missing' => true] && $calls === [], 'Without choparp: nothing starts, missing reported.');
foreach (glob($root . '/var/run/*') ?: [] as $file) unlink($file);
rmdir($root . '/var/run');
rmdir($root . '/var');
rmdir($root);

// ---- Form descriptor ------------------------------------------------------------------------------------------------------
$schema = VirtualIpForm::Create->schema($doc);
parpCheck(array_keys($schema['fields']) === ['revision', 'mode', 'role', 'type', 'address', 'subnet_bits', 'noexpand', 'password', 'password_confirm',
		'vhid', 'advbase', 'advskew', 'description']
	&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0] && $schema['choiceLabels']['mode']['proxyarp'] === 'Proxy ARP', 'Pinned field order and labels.');
foreach ($schema['fields'] as $name => $field) parpCheck(is_bool($field['required']), "$name needs an explicit required flag.");
echo "ProxyArpTest OK\n";
