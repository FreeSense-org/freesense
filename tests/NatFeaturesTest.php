<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * NAT beyond IPv4 TCP/UDP: IPv6 port forwards and their rules and reflection, other protocols, alias and interface targets, filter
 * rule association, separators, outbound pools and families, 1:1 exceptions and other interfaces, NPt and their 1.2 import.
 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Nat\ForwardSeparators;
use FreeSense\Firewall\Nat\NptMappings;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Http\Firewall\ForwardSeparatorForm;
use FreeSense\Http\Firewall\NptForm;
use FreeSense\Http\Firewall\OneToOneForm;
use FreeSense\Http\Firewall\OutboundMappingForm;
use FreeSense\Http\Firewall\PortForwardForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function natCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function natLines(SavedCandidate $candidate): array {
	return array_map(static fn(string $line): string => (string)preg_replace('/ label "[^"]*"| ridentifier [0-9]+| # LAN .*$/', '', $line),
		explode("\n", $candidate->text));
}

function natHas(SavedCandidate $candidate, string ...$lines): void {
	foreach ($lines as $line) natCheck(in_array($line, natLines($candidate), true), "Missing: $line\n{$candidate->text}");
}

function natCompile(ConfigurationStore $store): SavedCandidate {
	$candidate = SavedCandidate::fromDocument($store->document(), includeManagement: false);
	$again = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision,
		json_decode(json_encode($candidate->input(), JSON_THROW_ON_ERROR), true));
	natCheck($again->text === $candidate->text, "The journaled input rebuilds the same ruleset.\n{$candidate->text}\n{$again->text}");
	return $candidate;
}

function natSubmit(ConfigurationStore $store, SystemCommand $form, array $values): array {
	$schema = $form->schema($store->document());
	$decoded = FormInput::read(['CONTENT_TYPE' => 'application/json'], $schema, json_encode($values, JSON_THROW_ON_ERROR));
	return $form->execute($store, $decoded, static fn() => null);
}

function natRefused(ConfigurationStore $store, SystemCommand $form, array $values, string $field): void {
	$before = $store->read();
	try {
		natSubmit($store, $form, $values);
	} catch (FormError $error) {
		natCheck($error->status === 422 && array_key_exists($field, $error->fields), "$field refusal, got " . json_encode($error->fields));
		natCheck($before === $store->read(), 'A refused command wrote nothing.');
		return;
	}
	throw new RuntimeException('Accepted: ' . json_encode($values));
}

$directory = sys_get_temp_dir() . '/fs20-nat-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces>'
		. '<wan><if>em0</if><enable/><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4><ipaddrv6>2001:db8:ffff::2</ipaddrv6><subnetv6>64</subnetv6></wan>'
		. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
		. '<opt1><if>em2</if><enable/><ipaddr>10.0.2.1</ipaddr><subnet>24</subnet></opt1></interfaces></freesense>');
	$store->editDocument(static function (DOMDocument $doc): bool {
		AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], 'Web6', ['2001:db8:1::10', '2001:db8:1::11']);
		AliasCatalog::Addresses->put($doc, AliasCatalog::Addresses->draft($doc)['revision'], 'Pool', ['203.0.113.8', '203.0.113.9']);
		AliasCatalog::Ports->put($doc, AliasCatalog::Ports->draft($doc)['revision'], 'Alt', ['8443', '9443']);
		return true;
	});
	$revision = static fn(): string => PortForwards::draft($store->document())['revision'];
	$base = ['enabled' => true, 'protocol' => 'tcp', 'public_port' => 443, 'target_port' => 443];

	// ---- IPv6 port forwards ---------------------------------------------------------------------------------------------
	$six = natSubmit($store, PortForwardForm::Create, ['revision' => $revision(), 'family' => 'inet6', 'target' => '2001:db8:1::10',
		'source' => '2001:db8:2::/48', 'description' => 'Web over IPv6'] + $base)['id'];
	$candidate = natCompile($store);
	$redirect = array_values(preg_grep('/^rdr on em0 inet6 /', natLines($candidate)))[0] ?? '';
	natCheck(preg_match('/^rdr on em0 inet6 proto tcp from 2001:db8:2::\/48 to \(em0:0\) port 443 tag (FS_WAN_RDR_[0-9a-f]{20}) -> 2001:db8:1::10 port 443$/', $redirect, $match) === 1,
		"IPv6 redirect: $redirect");
	natHas($candidate, "pass in quick on em0 inet6 proto tcp from 2001:db8:2::/48 to 2001:db8:1::10 port 443 tagged $match[1] keep state (floating)",
		"pass out quick on em1 inet6 proto tcp from 2001:db8:2::/48 to 2001:db8:1::10 port 443 tagged $match[1] keep state (floating)");
	natCheck(!preg_match('/^(?:no )?rdr on \S+ inet /m', $candidate->text), 'An IPv6 forward adds no IPv4 rule.');
	// The same port in IPv4 does not collide, and its rules stay IPv4 only.
	$four = natSubmit($store, PortForwardForm::Create, ['revision' => $revision(), 'target' => '192.0.2.10'] + $base)['id'];
	natCheck(substr_count(natCompile($store)->text, 'rdr on em0 inet6 ') === 1, 'One rule per family.');
	foreach ([['target' => 'fe80::1'], ['target' => '192.0.2.10'], ['target' => '2001:db8:9::1'], ['target' => '2001:db8:1::1']] as $bad) {
		natRefused($store, PortForwardForm::Create, ['revision' => $revision(), 'family' => 'inet6', 'public_port' => 8000] + $bad + $base, 'target');
	}
	natRefused($store, PortForwardForm::Create, ['revision' => $revision(), 'family' => 'inet6', 'public_port' => 8000, 'target' => '2001:db8:1::10',
		'source' => '192.0.2.5'] + $base, 'source');
	natRefused($store, PortForwardForm::Create, ['revision' => $revision(), 'family' => 'inet6', 'public_port' => 8000, 'target' => '2001:db8:1::10',
		'reflection' => 'proxy'] + $base, 'reflection');
	// A host alias target is a table pool.
	natSubmit($store, PortForwardForm::Create, ['revision' => $revision(), 'family' => 'inet6', 'filter' => 'rules', 'public_port' => 8080,
		'target' => '@Web6'] + $base);
	$table = '<' . AliasTables::nativeName('Web6') . '>';
	natHas(natCompile($store), "rdr on em0 inet6 proto tcp from any to (em0:0) port 8080 -> $table port 443 round-robin");

	// ---- Reflection ------------------------------------------------------------------------------------------------------
	$store->editDocument(static function (DOMDocument $doc): bool {
		$system = $doc->getElementsByTagName('system')->item(0);
		$system->appendChild($doc->createElement('enablenatreflectionpurenat', 'yes'));
		$system->appendChild($doc->createElement('enablenatreflectionhelper', 'yes'));
		return true;
	});
	natHas(natCompile($store), 'rdr on em1 inet6 proto tcp from 2001:db8:2::/48 to (em0:0) port 443 -> 2001:db8:1::10 port 443',
		'no nat on em1 inet6 from (em1) to (em1:network)', 'nat on em1 inet6 proto tcp from (em1:network) to 2001:db8:1::10 port 443 -> (em1:0)',
		'rdr on em2 inet proto tcp from any to 198.51.100.2 port 443 -> 192.0.2.10 port 443');

	// ---- Other protocols, targets and the associated rule -----------------------------------------------------------------
	natSubmit($store, PortForwardForm::Create, ['revision' => $revision(), 'enabled' => true, 'protocol' => 'gre', 'target' => '192.0.2.20',
		'filter' => 'rules', 'reflection' => 'disable']);
	natHas(natCompile($store), 'rdr on em0 inet proto gre from any to 198.51.100.2 -> 192.0.2.20');
	natRefused($store, PortForwardForm::Create, ['revision' => $revision(), 'protocol' => 'esp', 'target' => '192.0.2.21'] + $base, 'protocol');
	$linked = natSubmit($store, PortForwardForm::Create, ['revision' => $revision(), 'filter' => 'associated', 'public_port' => 2222,
		'target' => '192.0.2.22', 'target_port' => 22, 'description' => 'SSH'] + $base)['id'];
	$rules = static fn(): array => StoredPolicy::fromDocument($store->document())['rules'];
	$row = static fn(string $id): array => array_column(PortForwards::draft($store->document())['forwards'], null, 'id')[$id] ?? [];
	natCheck(count($rules()) === 1 && $row($linked)['rule'] === $rules()[0]['id'] && $rules()[0]['destination'] === '192.0.2.22'
		&& $rules()[0]['destination_port'] === 22 && $rules()[0]['interface'] === 'wan' && $rules()[0]['description'] === 'NAT SSH', 'A linked rule is created.');
	natSubmit($store, PortForwardForm::Edit, ['revision' => $revision(), 'id' => $linked, 'enabled' => false, 'protocol' => 'tcp', 'public_port' => 2222,
		'target' => '192.0.2.23', 'target_port' => 22, 'filter' => 'associated']);
	natCheck(count($rules()) === 1 && $rules()[0]['destination'] === '192.0.2.23' && $rules()[0]['enabled'] === false, 'The linked rule follows.');
	natSubmit($store, PortForwardForm::Remove, ['revision' => $revision(), 'id' => $linked]);
	natCheck($rules() === [] && $row($linked) === [], 'The linked rule goes with the forward.');
	natSubmit($store, PortForwardForm::Create, ['revision' => $revision(), 'family' => 'inet6', 'filter' => 'unassociated', 'public_port' => 2223,
		'target' => '2001:db8:1::22', 'target_port' => 22] + $base);
	natCheck(count($rules()) === 1 && $rules()[0]['family'] === 'inet6' && $rules()[0]['destination'] === '2001:db8:1::22', 'An unassociated IPv6 rule is created once.');

	// Bulk and separators.
	$separators = static fn(): array => ForwardSeparators::draft($store->document());
	natSubmit($store, ForwardSeparatorForm::Create, ['revision' => $separators()['revision'], 'text' => 'Servers', 'color' => 'info', 'position' => 2]);
	natSubmit($store, PortForwardForm::Bulk, ['revision' => $revision(), 'ids' => [$six, $four], 'operation' => 'toggle']);
	natCheck($row($six)['enabled'] === false && $row($four)['enabled'] === false, 'Bulk toggle.');
	natSubmit($store, PortForwardForm::Bulk, ['revision' => $revision(), 'ids' => [$six], 'operation' => 'remove']);
	natCheck($row($six) === [] && $separators()['separators'][0]['position'] === 1, 'A separator stays between the same forwards.');
	// More than the former 64 entries.
	$store->editDocument(static function (DOMDocument $doc): bool {
		$rows = PortForwards::draft($doc)['forwards'];
		for ($i = 0; $i < 200; $i++) {
			$rows[] = ['id' => sprintf('%032x', 4096 + $i), 'enabled' => true, 'protocol' => 'udp', 'public_port' => 20000 + $i,
				'target' => '192.0.2.30', 'target_port' => 20000 + $i];
		}
		PortForwards::replace($doc, PortForwards::draft($doc)['revision'], $rows);
		return true;
	});
	natCheck(substr_count(natCompile($store)->text, "-> 192.0.2.30 port") >= 200, 'Two hundred forwards compile.');

	// ---- Outbound NAT ----------------------------------------------------------------------------------------------------
	$outbound = static fn(): string => OutboundMappings::draft($store->document())['revision'];
	$store->editDocument(static function (DOMDocument $doc): bool {
		OutboundMappings::save($doc, OutboundMappings::draft($doc)['revision'], 'hybrid', []);
		return true;
	});
	$any = ['enabled' => true, 'action' => 'nat', 'protocol' => 'any', 'source' => 'any', 'destination' => 'any'];
	natSubmit($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'source' => 'network:opt1', 'target' => '203.0.113.16/28',
		'pool_options' => 'round-robin sticky-address'] + $any);
	natSubmit($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'source' => '192.0.2.64/26', 'target' => '203.0.113.32/28',
		'pool_options' => 'source-hash', 'source_hash_key' => 'secret'] + $any);
	natSubmit($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'source' => '192.0.2.128/26', 'target' => '@Pool'] + $any);
	natSubmit($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'family' => 'inet6', 'source' => '2001:db8:1::/64',
		'target' => '2001:db8:ffff::100'] + $any);
	natSubmit($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'protocol' => 'udp', 'source' => 'self', 'destination_port' => 500,
		'static_port' => true, 'endpoint_independent' => true] + $any);
	natSubmit($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'protocol' => 'tcp', 'interface' => 'opt1', 'nat_port' => 10000,
		'nat_port_end' => 10100, 'add_top' => true] + $any);
	$pool = '<' . AliasTables::nativeName('Pool') . '>';
	natHas(natCompile($store), 'nat on em2 inet proto tcp from any to any -> (em2) port 10000:10100',
		'nat on em0 inet from (em2:network) to any -> 203.0.113.16/28 port 1024:65535 round-robin sticky-address',
		'nat on em0 inet from 192.0.2.64/26 to any -> 203.0.113.32/28 port 1024:65535 source-hash 0x' . md5('secret'),
		"nat on em0 inet from 192.0.2.128/26 to any -> $pool port 1024:65535 round-robin",
		'nat on em0 inet6 from 2001:db8:1::/64 to any -> 2001:db8:ffff::100 port 1024:65535',
		'nat on em0 inet proto udp from (self) to any port 500 -> (em0) static-port endpoint-independent');
	natRefused($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'target' => '@Pool', 'pool_options' => 'random'] + $any, 'pool_options');
	natRefused($store, OutboundMappingForm::Create, ['revision' => $outbound(), 'family' => 'inet46', 'source' => '192.0.2.0/24'] + $any, 'source');
	// 1.2: switching to manual writes the automatic rules out as mappings.
	$before = count(OutboundMappings::draft($store->document())['mappings']);
	FreeSense\Firewall\Nat\OutboundNat::change($store, $outbound(), 'manual');
	natCheck(count(OutboundMappings::draft($store->document())['mappings']) > $before, 'Manual mode starts from the generated rules.');

	// ---- 1:1 and NPt -----------------------------------------------------------------------------------------------------
	$binat = static fn(): string => OneToOneMappings::draft($store->document())['revision'];
	natSubmit($store, OneToOneForm::Create, ['revision' => $binat(), 'enabled' => true, 'no_binat' => true, 'internal' => '10.0.2.5', 'destination' => 'any',
		'interface' => 'wan']);
	natSubmit($store, OneToOneForm::Create, ['revision' => $binat(), 'enabled' => true, 'external' => '203.0.113.60', 'internal' => '10.0.2.0/30',
		'destination' => '198.51.100.9', 'destination_not' => true, 'reflection' => 'enable']);
	natSubmit($store, OneToOneForm::Create, ['revision' => $binat(), 'enabled' => true, 'family' => 'inet6', 'external' => '2001:db8:ffff::55',
		'internal' => '2001:db8:1::55', 'destination' => 'any']);
	$candidate = natCompile($store);
	natHas($candidate, 'no binat on em0 inet from 10.0.2.5 to any', 'binat on em0 inet from 10.0.2.0/30 to ! 198.51.100.9 -> 203.0.113.60/30',
		'binat on em0 inet6 from 2001:db8:1::55 to any -> 2001:db8:ffff::55',
		'rdr on em2 inet from ! 198.51.100.9 to 203.0.113.60/30 -> 10.0.2.0/30 bitmask');
	$npt = static fn(): string => NptMappings::draft($store->document())['revision'];
	natSubmit($store, NptForm::Create, ['revision' => $npt(), 'enabled' => true, 'internal' => 'fd00:1::/64', 'external' => '2001:db8:abcd::/64']);
	natHas(natCompile($store), 'binat on em0 inet6 from fd00:1::/64 to any -> 2001:db8:abcd::/64');
	natRefused($store, NptForm::Create, ['revision' => $npt(), 'enabled' => true, 'internal' => 'fd00:2::/64', 'external' => '2001:db8:abce::/60'], 'external');
	$store->editDocument(static function (DOMDocument $doc): bool {
		$active = NptMappings::active($doc, static fn(): string => '2001:db8:77::/64');
		natCheck($active !== null, 'NPt stays active.');
		return false;
	});
} finally {
	foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	@rmdir($directory);
}

// ---- 1.2 import ----------------------------------------------------------------------------------------------------------------
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$forward = static fn(string $body): string => "<rule>$body</rule>";
$added = $forward('<interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>gre</protocol><source><any></any></source>'
	. '<destination><network>wanip</network></destination><target>192.168.1.40</target><descr>Tunnel</descr>')
	. $forward('<interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source><any></any></source>'
		. '<destination><network>wanip</network><port>8022</port></destination><target>192.168.1.41</target><local-port>22</local-port>'
		. '<natreflection>enable</natreflection><nosync></nosync><descr>Named port</descr>')
	. '<separator><sep0><row>fr1</row><text>Servers</text><color>bg-warning</color><if>wan</if></sep0></separator>';
$source = str_replace('</outbound>', '</outbound>' . $added, $full);
$source = str_replace('<mode>hybrid</mode>', '<mode>hybrid</mode><rule><interface>wan</interface><source><network>192.168.1.0/24</network></source>'
	. '<destination><any></any></destination><target>198.51.100.32</target><target_subnet>28</target_subnet><poolopts>bitmask</poolopts><natport></natport>'
	. '<descr>Pool</descr></rule>', $source);
$result = ConfigurationImporter12::analyse($source);
$report = implode(' | ', $result['report']['unsupported']);
natCheck(!str_contains($report, 'Tunnel') && !str_contains($report, 'Named port') && !str_contains($report, 'Pool'), "Imported: $report");
$imported = ConfigurationDocument::parse($result['xml']);
$rows = array_column(PortForwards::draft($imported)['forwards'], null, 'description');
natCheck($rows['Tunnel']['protocol'] === 'gre' && $rows['Named port']['target_port'] === 22 && $rows['Named port']['reflection'] === 'proxy'
	&& $rows['Named port']['no_sync'] === true, 'Protocols, named ports, NAT + Proxy and no sync import.');
natCheck(ForwardSeparators::rows($imported)[0]['text'] === 'Servers' && ForwardSeparators::rows($imported)[0]['color'] === 'warning', 'Separators import.');
natCheck(OutboundMappings::draft($imported)['mappings'][0]['pool_options'] === 'bitmask'
	&& OutboundMappings::draft($imported)['mappings'][0]['target'] === '198.51.100.32/28', 'Outbound pools import.');

echo "IPv6 and other NAT features, their rules, associations, pools, 1:1, NPt and import verified.\n";

// ---- NAT64 (firewall rule option) --------------------------------------------------------------------------------------------
$nat64 = '<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></wan>'
	. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces>'
	. '<firewall><rule id="' . str_repeat('f', 32) . '" enabled="true" action="pass" source="any" destination="64:ff9b::/96" family="inet6" nat64="auto"/></firewall></freesense>';
$candidate = SavedCandidate::fromDocument(ConfigurationDocument::parse($nat64), includeManagement: false);
natCheck(preg_match('/^pass in quick on em1 inet6 from any to 64:ff9b::\/96.* af-to inet from \(em0:0\)/m', $candidate->text) === 1
	&& substr_count($candidate->text, 'block drop in quick inet6 from any to 64:ff9b::') === 16
	&& !preg_match('/^pass out quick inet6 /m', $candidate->text), "NAT64 pass:\n" . $candidate->text);
natCheck(SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input())->text === $candidate->text, 'NAT64 replays.');
foreach (['action="block"' => 'action="pass"', 'family="inet"' => 'family="inet6"', 'nat64="2001:db8::1"' => 'nat64="auto"'] as $bad => $good) {
	try {
		StoredPolicy::fromDocument(ConfigurationDocument::parse(str_replace($good, $bad, $nat64)));
		throw new LogicException("Accepted NAT64 with $bad");
	} catch (InvalidArgumentException) {
	}
}
echo "NAT64 pass rules verified.\n";
