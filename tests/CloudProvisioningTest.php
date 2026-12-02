<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Cloud first boot: what is written into the configuration, what is refused, and that it happens once per instance.
use FreeSense\Auth\Accounts\AccountDocument;
use FreeSense\Cloud\CloudConfiguration;
use FreeSense\Cloud\CloudMetadata;
use FreeSense\Cloud\CloudProvisioning;
use FreeSense\Cloud\CloudRefused;
use FreeSense\Cloud\RoleAssignment;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Management\ManagementSources;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Management\WebUiSettings;
use FreeSense\System\Admin\AdminAccessConfig;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function value(string $xml, string $query): string {
	return (new DOMXPath(ConfigurationDocument::parse($xml)))->evaluate("string($query)");
}

$key = 'ssh-ed25519 ' . base64_encode(str_repeat('k', 32)) . ' operator';
$cards = [['name' => 'vtnet0', 'mac' => '02:00:00:00:00:01'], ['name' => 'vtnet1', 'mac' => '02:00:00:00:00:02']];
$inside = ['name' => 'vtnet1', 'addresses' => ['192.168.50.1/24'], 'gateway4' => '192.168.50.254'];
$query = static fn(array $interfaces, array $over = []): CloudMetadata => CloudMetadata::fromQuery($over + ['instance_id' => 'i-1',
	'fqdn' => 'edge.lab.example', 'ssh_authorized_keys' => [$GLOBALS['key']], 'network' => ['interfaces' => $interfaces]]);
$apply = static fn(CloudMetadata $data, ?array $detected = null): array => CloudConfiguration::apply(ConfigurationStore::INITIAL_XML, $data,
	RoleAssignment::assign($data->interfaces, $detected ?? $GLOBALS['cards'], $data->roles));
$refused = static function (callable $run, string $contains): void {
	try {
		$run();
	} catch (CloudRefused $error) {
		check(str_contains($error->getMessage(), $contains), 'Refusal message: ' . $error->getMessage());
		return;
	}
	throw new RuntimeException("Expected a refusal mentioning: $contains");
};

// 1. DHCP WAN and static LAN.
$result = $apply($query([['name' => 'vtnet0', 'dhcp4' => true, 'dns' => ['192.0.2.53'], 'default_route' => true], $inside], ['timezone' => 'Europe/Berlin']));
$xml = $result['xml'];
check(value($xml, '//system/hostname') === 'edge' && value($xml, '//system/domain') === 'lab.example' && value($xml, '//system/timezone') === 'Europe/Berlin'
	&& value($xml, '//system/dnsserver') === '192.0.2.53' && value($xml, '//cloudinit/instance_id') === 'i-1', 'Names, time zone, DNS and instance.');
check(value($xml, '//interfaces/wan/if') === 'vtnet0' && value($xml, '//interfaces/wan/ipaddr') === 'dhcp' && value($xml, '//interfaces/wan/upstream4') === 'dhcp'
	&& value($xml, '//interfaces/lan/ipaddr') === '192.168.50.1' && value($xml, '//interfaces/lan/subnet') === '24', 'The cards.');
check(count($result['notes']) === 1 && str_contains($result['notes'][0], 'gateway'), 'An inside gateway is reported, not set up.');
$document = ConfigurationDocument::parse($xml);
SavedCandidate::fromDocument($document);
$admin = array_find((new AccountDocument($document))->users(), static fn(array $user): bool => $user['uid'] === '0');
check($admin['hash'] === CloudConfiguration::LOCKED && trim($admin['keys']) === $key && !WebUiSettings::administratorPassword($document),
	'The administrator has keys and no password.');
$ssh = AdminAccessConfig::sshd(AdminAccessConfig::stored($document));
check($ssh->enabled && $ssh->authentication === 'enabled' && value($xml, '//lan_webui/mode') === 'enabled', 'Secure Shell with keys only.');
check(!str_contains($xml, '<dhcpd'), 'No DHCP server is started on a cloud network.');
$noKeys = $apply($query([['name' => 'vtnet0', 'dhcp4' => true], $inside], ['ssh_authorized_keys' => []]))['xml'];
check(!AdminAccessConfig::sshd(AdminAccessConfig::stored(ConfigurationDocument::parse($noKeys)))->enabled && !str_contains($noKeys, 'authorizedkeys'),
	'Without keys Secure Shell stays off.');

// 2. Static WAN.
$static = $apply($query([['name' => 'vtnet0', 'addresses' => ['198.51.100.10/24'], 'gateway4' => '198.51.100.1', 'default_route' => true, 'mtu' => 1450], $inside]))['xml'];
check(value($static, '//interfaces/wan/ipaddr') === '198.51.100.10' && value($static, '//interfaces/wan/upstream4') === '198.51.100.1'
	&& value($static, '//interfaces/wan/mtu') === '1450', 'A static WAN with its gateway.');

// 3. One card: a single-interface appliance with Secure Shell only, never open to every source.
$one = $query([['name' => 'vtnet0', 'addresses' => ['198.51.100.10/24'], 'gateway4' => '198.51.100.1', 'mtu' => 1450]]);
$single = $apply($one, [$cards[0]]);
$document = ConfigurationDocument::parse($single['xml']);
check(ApplianceTopology::of($document)->single && value($single['xml'], '//interfaces/wan/ipaddr') === 'dhcp'
	&& value($single['xml'], '//interfaces/wan/upstream4') === 'dhcp' && value($single['xml'], '//interfaces/wan/mtu') === '1450'
	&& !str_contains($single['xml'], '<lan>') && value($single['xml'], '//unbound/active_interface') === 'lo0'
	&& value($single['xml'], '//lan_webui/mode') === 'disabled' && !str_contains($single['xml'], '<sources>'), 'One card: ' . $single['xml']);
$permit = ManagementPermit::fromDocument($document);
check($permit !== null && $permit->input['lockout'] === [22] && $permit->input['sources'] === ManagementSources::PRIVATE, 'One card permits SSH from private networks.');
$text = SavedCandidate::fromDocument($document)->text;
// An sshguard block on the WebUI port can coexist with the private SSH permit.
check(str_contains($text, 'from 10.0.0.0/8 to (vtnet0) port 22') && !preg_match('/pass in[^\n]* from any /', $text)
	&& !preg_match('/^pass in\b[^\n]*\bport\b[^\n]*\b443\b/m', $text), 'Single-interface provisioning exposed an inbound management service.');
check(str_contains(implode(' ', $single['notes']), '10.0.0.0/8'), 'The console names who may connect.');
// The datasource's management networks replace the default; "any", wide prefixes and IPv6 never open it.
$limited = $apply($query([['name' => 'vtnet0', 'dhcp4' => true]], ['freesense' => ['management_cidrs' => ['203.0.113.7/32', '0.0.0.0/0', '2001:db8::/32']]]), [$cards[0]]);
check(value($limited['xml'], '//lan_webui/sources') === '203.0.113.7' && count($limited['notes']) === 3
	&& !preg_match('/pass in[^\n]* from any /', SavedCandidate::fromDocument(ConfigurationDocument::parse($limited['xml']))->text), 'Management networks: ' . $limited['xml']);
$open = $apply($query([['name' => 'vtnet0', 'dhcp4' => true]], ['freesense' => ['management_cidrs' => ['0.0.0.0/0']]]), [$cards[0]]);
check(!str_contains($open['xml'], '<sources>'), '0.0.0.0/0 falls back to the private networks.');
$refused(static fn() => $apply($query([['name' => 'vtnet0', 'dhcp4' => true]], ['freesense' => ['management_cidrs'
	=> array_map(static fn(int $i): string => "192.0.2.$i/32", range(1, 9))]]), [$cards[0]]), 'at most 8');
$locked = $apply($query([['name' => 'vtnet0', 'dhcp4' => true]], ['ssh_authorized_keys' => []]), [$cards[0]]);
check(ManagementPermit::fromDocument(ConfigurationDocument::parse($locked['xml'])) === null, 'Without keys nothing is opened.');

// A DHCP LAN and a DHCP OPT beside the WAN; a LAN without any address is refused.
$leased = $apply($query([['name' => 'vtnet0', 'dhcp4' => true, 'default_route' => true], ['name' => 'vtnet1', 'dhcp4' => true]]))['xml'];
check(value($leased, '//interfaces/lan/ipaddr') === 'dhcp' && !str_contains($leased, '<dhcpd') && !ApplianceTopology::of(ConfigurationDocument::parse($leased))->single, 'DHCP LAN.');
SavedCandidate::fromDocument(ConfigurationDocument::parse($leased));
$third = [...$cards, ['name' => 'vtnet2', 'mac' => '02:00:00:00:00:03']];
$optional = $apply($query([['name' => 'vtnet0', 'dhcp4' => true, 'default_route' => true], $inside, ['name' => 'vtnet2', 'dhcp4' => true]]), $third)['xml'];
check(value($optional, '//interfaces/opt1/ipaddr') === 'dhcp', 'DHCP on an optional interface.');
$refused(static fn() => $apply($query([['name' => 'vtnet0', 'dhcp4' => true], ['name' => 'vtnet1']])), 'static IPv4 address or DHCP');

// 4. Refusals: unusable networks.
$refused(static fn() => $apply($query([['name' => 'vtnet0', 'addresses' => ['198.51.100.10/24'], 'default_route' => true], $inside])), 'gateway');
$refused(static fn() => $apply($query([['name' => 'vtnet0', 'addresses' => ['198.51.100.10/24'], 'gateway4' => '203.0.113.1', 'default_route' => true], $inside])), 'cannot be used');
$refused(static fn() => $apply($query([['name' => 'vtnet0', 'dhcp4' => true], $inside], ['freesense' => ['interfaces' => ['vtnet1' => 'opt1']]])), 'WAN and one as LAN');

// Proxmox's network config version 1, from the datasource to the saved interfaces.
$pve = [['name' => 'vtnet0', 'mac' => 'bc:24:11:00:00:01'], ['name' => 'vtnet1', 'mac' => 'bc:24:11:00:00:02']];
$fixture = static fn(string $name): CloudMetadata => CloudMetadata::fromQuery(['instance_id' => 'i-1', 'ssh_authorized_keys' => [$GLOBALS['key']],
	'network' => json_decode(file_get_contents(__DIR__ . "/fixtures/cloud/$name.json"), true)]);
foreach (['proxmox-dhcp-wan' => ['vtnet0', 'vtnet1'], 'proxmox-lan-first' => ['vtnet1', 'vtnet0'], 'proxmox-static-wan' => ['vtnet1', 'vtnet0']]
	as $name => [$wanDevice, $lanDevice]) {
	$saved = $apply($fixture($name), $pve)['xml'];
	check(value($saved, '//interfaces/wan/if') === $wanDevice && value($saved, '//interfaces/lan/if') === $lanDevice
		&& value($saved, '//interfaces/lan/ipaddr') === '192.168.50.1' && value($saved, '//interfaces/lan/subnet') === '24', "Proxmox: $name");
}
// A gateway typed on the inside card and DHCP outside: refused, never a firewall managed from the wrong side.
$swapped = json_decode(file_get_contents(__DIR__ . '/fixtures/cloud/proxmox-lan-first.json'), true);
$swapped['config'][0]['subnets'][0]['gateway'] = '192.168.50.254';
$refused(static fn() => $apply(CloudMetadata::fromQuery(['instance_id' => 'i-1', 'network' => $swapped]), $pve), 'static IPv4');

// A DHCP LAN only where the roles are stated: with two DHCP cards and nothing else, card order would be a guess.
$both = ['version' => 1, 'config' => array_map(static fn(array $card): array => ['type' => 'physical', 'name' => $card['name'],
	'mac_address' => $card['mac'], 'subnets' => [['type' => 'dhcp4']]], $pve)];
$refused(static fn() => $apply(CloudMetadata::fromQuery(['instance_id' => 'i-1', 'network' => $both]), $pve), 'which interface is the WAN');
$named = $apply(CloudMetadata::fromQuery(['instance_id' => 'i-1', 'network' => $both, 'freesense' => ['interfaces' => ['vtnet1' => 'wan']]]), $pve)['xml'];
check(value($named, '//interfaces/wan/if') === 'vtnet1' && value($named, '//interfaces/lan/ipaddr') === 'dhcp', 'Named roles allow a DHCP LAN.');
// One Proxmox card: a single-interface appliance, never open to every source, whatever the card was given.
foreach (['dhcp4' => ['type' => 'dhcp4'], 'static' => ['type' => 'static', 'address' => '198.51.100.10/24', 'gateway' => '198.51.100.1']] as $kind => $subnet) {
	$alone = $apply(CloudMetadata::fromQuery(['instance_id' => 'i-1', 'ssh_authorized_keys' => [$key], 'network' => ['version' => 1,
		'config' => [['type' => 'physical', 'name' => 'eth0', 'mac_address' => $pve[0]['mac'], 'subnets' => [$subnet]]]]]), [$pve[0]])['xml'];
	$document = ConfigurationDocument::parse($alone);
	check(ApplianceTopology::of($document)->single && value($alone, '//lan_webui/mode') === 'disabled'
		&& ManagementPermit::fromDocument($document)->input['sources'] === ManagementSources::PRIVATE
		&& !preg_match('/pass in[^
]* from any /', SavedCandidate::fromDocument($document)->text), "Proxmox with one card: $kind");
}

// The NoCloud example of the 1.2 documentation (getting-started/cloud-images): user data roles and management_cidrs, and
// a dual-stack network config version 2.
$docs = CloudMetadata::fromQuery(['instance_id' => 'edge-001', 'local_hostname' => 'edge-001.example.net', 'timezone' => 'Europe/Copenhagen',
	'ssh_authorized_keys' => [$key], 'freesense' => ['management_cidrs' => ['203.0.113.10/32'],
		'interfaces' => [['match' => '52:54:00:12:34:56', 'role' => 'wan'], ['match' => '52:54:00:12:34:57', 'role' => 'lan']]],
	'network' => ['version' => 2, 'ethernets' => [
		'uplink' => ['match' => ['macaddress' => '52:54:00:12:34:56'], 'dhcp4' => true, 'dhcp6' => true],
		'inside' => ['match' => ['macaddress' => '52:54:00:12:34:57'], 'addresses' => ['10.20.0.1/24', '2001:db8:20::1/64'],
			'nameservers' => ['addresses' => ['192.0.2.53', '2001:db8::53']]]]]]);
$saved = $apply($docs, [['name' => 'vtnet0', 'mac' => '52:54:00:12:34:57'], ['name' => 'vtnet1', 'mac' => '52:54:00:12:34:56']]);
check(value($saved['xml'], '//interfaces/wan/if') === 'vtnet1' && value($saved['xml'], '//interfaces/wan/ipaddr') === 'dhcp'
	&& value($saved['xml'], '//interfaces/wan/ipaddrv6') === 'dhcp6' && value($saved['xml'], '//interfaces/lan/ipaddr') === '10.20.0.1'
	&& value($saved['xml'], '//interfaces/lan/ipaddrv6') === '2001:db8:20::1' && value($saved['xml'], '//interfaces/lan/subnetv6') === '64'
	&& value($saved['xml'], 'count(//system/dnsserver)') === '2' && !str_contains($saved['xml'], '203.0.113.10') && $saved['notes'] === [],
	'The documented example; management_cidrs add nothing with two cards.');
$noted = $apply($query([['name' => 'vtnet0', 'dhcp4' => true], $inside + ['slaac' => true]]))['notes'];
check(count(preg_grep('/SLAAC/', $noted)) === 1, 'IPv6 from the network on the LAN is reported, not set up.');

// 5. Once per instance, late keys, a new instance, and the markers the configuration service acts on.
$directory = sys_get_temp_dir() . '/fs20-cloud-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$applied = [];
	$provisioning = new CloudProvisioning($store, static function (string $xml) use (&$applied): void {
		$applied[] = $xml;
	}, $directory . '/fleet');
	$cardsMeta = [['name' => 'vtnet0', 'dhcp4' => true], $inside];
	$first = $query($cardsMeta, ['ssh_authorized_keys' => [], 'freesense' => ['fleet' => ['version' => 1, 'mode' => 'pin', 'link' => 'https://fleet.example/j']]]);
	check($provisioning->run($first, $cards)['state'] === 'applied' && is_file("$directory/restore-pending") && count($applied) === 1
		&& json_decode(file_get_contents("$directory/fleet/seed.json"), true)['mode'] === 'pin', 'First boot applies, marks the accounts and leaves the seed.');
	check($provisioning->run($first, $cards)['state'] === 'unchanged' && count($applied) === 1, 'A second boot changes nothing.');
	$store->save(str_replace('<hostname>edge</hostname>', '<hostname>renamed</hostname>', $store->read()));
	check($provisioning->run($query($cardsMeta), $cards)['state'] === 'keys' && value($store->read(), '//system/hostname') === 'renamed'
		&& str_contains($store->read(), 'authorizedkeys'), 'Late keys are added; the operator\'s changes stay.');
	check($provisioning->run($query($cardsMeta), $cards)['state'] === 'unchanged', 'Keys are added once.');
	check($provisioning->run($query($cardsMeta, ['instance_id' => 'i-2']), $cards)['state'] === 'applied' && value($store->read(), '//system/hostname') === 'edge',
		'A new instance is set up again.');
	$before = $store->read();
	$bad = $query([['name' => 'vtnet0', 'dhcp4' => true], ['name' => 'vtnet1']], ['instance_id' => 'i-3']);
	$refused(static fn() => $provisioning->run($bad, $cards), 'static IPv4');
	check($store->read() === $before && !(new SetupGuideMarker($directory))->pending(), 'A refused machine keeps its configuration.');
	// Refused on a machine that had no configuration yet: it stays unconfigured, so the Setup Guide still opens.
	unlink("$directory/config.xml");
	$refused(static fn() => $provisioning->run($bad, $cards), 'static IPv4');
	check((new SetupGuideMarker($directory))->pending(), 'A refused fresh machine is marked for the Setup Guide.');
} finally {
	foreach (glob("$directory/{,*/}{,.}*", GLOB_BRACE) ?: [] as $file) {
		if (is_file($file)) {
			unlink($file);
		}
	}
	@rmdir("$directory/fleet");
	@rmdir($directory);
}
echo "Cloud provisioning checks passed.\n";
