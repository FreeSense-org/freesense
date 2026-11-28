<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Exercise the default firewall baseline with the real journal, writers and compiler and a fake packet filter. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ApplianceConsole;
use FreeSense\Console\ConsoleDashboard;
use FreeSense\Console\FirewallRecovery;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Diagnostics\SnapshotCollector;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

const LAN = '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';
const WAN_STATIC = '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>';
const WAN_DHCP = '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>';
const OTHER = '<system><hostname>fs-test</hostname><webgui><protocol>https</protocol></webgui></system>'
	. '<dhcpd><lan><enable/><range><from>192.0.2.100</from><to>192.0.2.199</to></range></lan></dhcpd>';

function configuration(string $interfaces): string {
	return '<freesense format="2.0">' . OTHER . '<interfaces>' . $interfaces . '</interfaces></freesense>';
}

function fixture(string $xml, ?Closure $hook = null): array {
	$dir = sys_get_temp_dir() . '/freesense-default-policy-' . bin2hex(random_bytes(8));
	mkdir($dir, 0700);
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$kernel = new TestPacketFilter();
	$service = new PolicyActivation($store, new ActivationJournal($dir), $kernel);
	return [$dir, $store, $kernel, $service, new DefaultPolicy($store, $service, $hook)];
}

function cleanup(string $dir): void {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		is_dir($entry) ? (basename($entry) === '.' || basename($entry) === '..' ? null : cleanup($entry)) : unlink($entry);
	}
	@rmdir($dir);
}

function candidateText(ConfigurationStore $store): string {
	return SavedCandidate::fromDocument($store->document())->text;
}

$dirs = [];
try {
	// LAN only: default deny with LAN allowed, no NAT, PF enabled and confirmed.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN));
	$dirs[] = $dir;
	$before = $store->read();
	$first = $default->ensure();
	$text = candidateText($store);
	verifyActivation($first['state'] === 'confirmed' && $kernel->native['enabled'] && $service->status()['active_sha256'] === $first['sha256'],
		'LAN-only baseline was not confirmed and active.');
	verifyActivation(str_contains($text, 'pass in quick on em0 inet from any to any') && !str_contains($text, 'nat on')
		&& str_starts_with($text, "block drop all\n") && !str_contains($text, 'pass in quick on em0 inet6'), 'LAN-only default text is wrong.');
	verifyActivation($service->status()['last_confirmed_sha256'] === $first['sha256'], 'Baseline is not the recovery baseline.');
	$loads = $kernel->loads;
	$second = $default->ensure();
	verifyActivation($second['state'] === 'unchanged' && $kernel->loads === $loads && $second['sha256'] === $first['sha256'], 'A second ensure rewrote the baseline.');
	// Byte-for-byte: only the firewall section was appended to the saved configuration.
	$after = $store->read();
	// The ordinary writer adds the XML declaration and a final newline; everything else outside the new section is unchanged.
	$stripped = preg_replace('~<firewall>.*?</firewall>~s', '', preg_replace('~\A<\?xml[^>]*\?>\n~', '', $after));
	verifyActivation(rtrim($stripped, "\n") === $before, 'Unrelated configuration bytes changed.');

	// Cold boot: the confirmed generation is restored, never regenerated.
	$kernel->reset();
	$boot = new DefaultPolicy($store, new PolicyActivation($store, new ActivationJournal($dir), $kernel));
	$cold = $boot->ensure();
	verifyActivation($cold['sha256'] === $first['sha256'] && $kernel->native['enabled'] && $store->read() === $after, 'Cold boot did not restore the baseline.');

	// LAN and static WAN: outbound NAT, inbound WAN denied by the default deny.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN . WAN_STATIC));
	$dirs[] = $dir;
	$result = $default->ensure();
	$text = candidateText($store);
	verifyActivation($result['state'] === 'confirmed' && str_contains($text, 'nat on em1 inet from 192.0.2.0/24 to any -> (em1)')
		&& str_contains($text, 'pass in quick on em0') && !str_contains($text, 'pass in quick on em1'), 'LAN+WAN default is wrong.');
	verifyActivation(str_contains($store->read(), '<mode>automatic</mode>'), 'Automatic NAT was not saved.');

	// DHCP WAN: NAT and the DHCP client renewal rule, no WAN pass rules.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN . WAN_DHCP));
	$dirs[] = $dir;
	$result = $default->ensure();
	$text = candidateText($store);
	verifyActivation($result['state'] === 'confirmed' && str_contains($text, 'nat on em1') && str_contains($text, 'pass out quick on em1 inet proto udp')
		&& !str_contains($text, 'pass in quick on em1'), 'DHCP WAN default is wrong.');

	// IPv6 LAN gets the second default rule, in order.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(
		'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>' . WAN_STATIC));
	$dirs[] = $dir;
	$result = $default->ensure();
	$text = candidateText($store);
	verifyActivation($result['state'] === 'confirmed' && strpos($text, 'inet from any to any') < strpos($text, 'inet6 from any to any'), 'IPv6 default rule is missing.');
	$rules = (new StoredPolicy($store))->read()['rules'];
	verifyActivation(array_column($rules, 'description') === [DefaultPolicy::LAN_IPV4, DefaultPolicy::LAN_IPV6], 'Default rule descriptions changed.');

	// Reassignment follows while the policy is still the default.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN));
	$dirs[] = $dir;
	$lanOnly = $default->ensure();
	$ids = array_column((new StoredPolicy($store))->read()['rules'], 'id');
	// The console writes the WAN into the existing configuration, as WanAddress does.
	$store->save(str_replace('</interfaces>', WAN_STATIC . '</interfaces>', $store->read()));
	$withWan = $default->ensure();
	verifyActivation($withWan['state'] === 'confirmed' && $withWan['sha256'] !== $lanOnly['sha256'] && str_contains(candidateText($store), 'nat on em1'),
		'Assigning the WAN did not extend the default.');
	verifyActivation(array_column((new StoredPolicy($store))->read()['rules'], 'id') === $ids, 'Default rule identity changed on reassignment.');
	$store->save(str_replace('em0', 'em2', $store->read()));
	$moved = $default->ensure();
	verifyActivation($moved['state'] === 'confirmed' && str_contains(candidateText($store), 'pass in quick on em2'), 'LAN reassignment was not followed.');

	// An administrator-confirmed policy is never overwritten, by reassignment or a second boot.
	$policy = new StoredPolicy($store);
	$saved = $policy->read();
	$policy->replace($saved['revision'], [...$saved['rules'], ['enabled' => true, 'action' => 'block', 'source' => 'any', 'destination' => '203.0.113.9']]);
	$digest = $service->status()['configured_sha256'];
	$service->apply($digest);
	$operator = $store->read();
	$store->save(str_replace('em2', 'em3', $operator));
	$kept = $store->read();
	$loads = $kernel->loads;
	$result = $default->ensure();
	verifyActivation($result['state'] === 'operator' && $kernel->loads === $loads && $store->read() === $kept, 'An operator policy was overwritten.');
	$kernel->reset();
	$result = (new DefaultPolicy($store, new PolicyActivation($store, new ActivationJournal($dir), $kernel)))->ensure();
	verifyActivation($result['state'] === 'operator' && $store->read() === $kept, 'A second boot changed an operator policy.');

	// Cold boot after the assignments changed on a default baseline: replaced, with the old generation kept as previous.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN . WAN_STATIC));
	$dirs[] = $dir;
	$old = $default->ensure();
	$kernel->reset();
	$store->save(str_replace('em0', 'em2', $store->read()));
	$cold = new DefaultPolicy($store, new PolicyActivation($store, new ActivationJournal($dir), $kernel));
	$restored = $cold->ensure();
	verifyActivation($restored['state'] === 'confirmed' && $restored['sha256'] !== $old['sha256'] && $kernel->native['enabled']
		&& str_contains(candidateText($store), 'pass in quick on em2')
		&& (new ActivationJournal($dir))->read()['previous']['sha256'] === $old['sha256'], 'A stale default baseline was not replaced on a cold boot.');
	// The same situation under an operator-confirmed policy stays untouched and is reported.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN . WAN_STATIC));
	$dirs[] = $dir;
	$default->ensure();
	$policy = new StoredPolicy($store);
	$saved = $policy->read();
	$policy->replace($saved['revision'], [...$saved['rules'], ['enabled' => true, 'action' => 'block', 'source' => 'any', 'destination' => '203.0.113.9']]);
	$service->apply($service->status()['configured_sha256']);
	$kernel->reset();
	$store->save(str_replace('em0', 'em2', $store->read()));
	$kept = $store->read();
	$result = (new DefaultPolicy($store, new PolicyActivation($store, new ActivationJournal($dir), $kernel)))->ensure();
	verifyActivation($result['state'] === 'operator' && $store->read() === $kept && !$kernel->native['enabled'], 'A stale operator policy was replaced.');
	// The operator can still apply the checked candidate over the cold filter: the old generation cannot be restored (its
	// interface is gone), and refusing would leave PF disabled for good.
	$cold = new PolicyActivation($store, new ActivationJournal($dir), $kernel);
	$digest = $cold->status()['configured_sha256'];
	$cold->apply($digest);
	verifyActivation($kernel->native['enabled'] && $cold->status()['active_sha256'] === $digest, 'A cold filter refused the checked candidate.');
	// A loaded filter that differs from the confirmed generation is still refused.
	$kernel->native = $kernel->nativeForText("pass all
");
	try {
		$cold->apply($digest);
		throw new LogicException('Replaced rules that were changed outside the service.');
	} catch (DomainException) {}

	// Deleting every default rule is an operator decision too.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN));
	$dirs[] = $dir;
	$default->ensure();
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], []);
	$service->apply($service->status()['configured_sha256']);
	$kept = $store->read();
	verifyActivation($default->ensure()['state'] === 'operator' && $store->read() === $kept, 'An emptied operator policy was refilled.');

	// A saved, unconfirmed draft is not replaced either.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN));
	$dirs[] = $dir;
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.50', 'destination' => 'any']]);
	$kept = $store->read();
	$result = $default->ensure();
	verifyActivation($result['state'] === 'operator' && $store->read() === $kept && !$kernel->native['enabled'] && str_contains($result['message'], 'draft'),
		'A saved draft was replaced or confirmed.');

	// No LAN: the compiler has nothing to confirm yet, so nothing is written or loaded. The LAN then creates the baseline.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(WAN_STATIC));
	$dirs[] = $dir;
	$kept = $store->read();
	$waiting = $default->ensure();
	verifyActivation($waiting['state'] === 'waiting' && $store->read() === $kept && !$kernel->native['enabled'] && $kernel->loads === 0
		&& DefaultPolicy::hasWan($store->document()) && !DefaultPolicy::hasWan(FreeSense\Config\ConfigurationDocument::parse('<freesense format="2.0"/>'))
		&& DefaultPolicy::rules($store->document()) === [], 'A LAN-less configuration was changed or loaded.');
	$store->save(configuration(LAN . WAN_STATIC));
	$created = $default->ensure();
	verifyActivation($created['state'] === 'confirmed' && str_contains(candidateText($store), 'nat on em1'), 'The LAN did not create the baseline.');

	// The management hook runs only while the policy is default-owned.
	$calls = 0;
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN), static function (ConfigurationStore $store) use (&$calls): void { ++$calls; });
	$dirs[] = $dir;
	$default->ensure();
	verifyActivation($calls === 1, 'Management hook was not called.');

	// Native refusal and foreign PF rules fail without a baseline and without changing the configuration.
	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN));
	$dirs[] = $dir;
	$kernel->native = $kernel->nativeForText("foreign\n");
	$result = $default->ensure();
	verifyActivation($result['state'] === 'failed' && $service->status()['last_confirmed_sha256'] === null, 'Foreign PF rules were overwritten.');
	$kernel->reset();
	$kernel->fault = 'refuse';
	$result = $default->ensure();
	verifyActivation($result['state'] === 'failed' && !$kernel->native['enabled'], 'A refused load was reported as confirmed.');
	$kernel->fault = '';
	verifyActivation($default->ensure()['state'] === 'confirmed', 'A retry after refusal did not confirm.');

	// Console: assignment message, recovery action and overview line.
	[$dir, $store, $kernel, $service, $default] = fixture('<freesense format="2.0"/>');
	$dirs[] = $dir;
	$collector = IfconfigFixture::collector(static fn(array $args): string => "em0: flags=1<UP> mtu 1500
");
	$console = new ApplianceConsole($store, $collector, 'UEFI', static function (): void {}, null, static fn(): string => $default->ensure()['message']);
	$message = $console->handle('lan em0');
	verifyActivation(str_starts_with($message, 'Saved LAN assignment: em0 (configuration only). Default firewall policy confirmed (')
		&& $kernel->native['enabled'], 'Console assignment did not confirm the default policy.');
	$broken = new ApplianceConsole($store, $collector, 'UEFI', static function (): void {}, null, static fn(): string => throw new Error('x'));
	verifyActivation(str_contains($broken->handle('lan em0'), 'could not be confirmed'), 'A failing baseline hid the assignment.');

	[$dir, $store, $kernel, $service, $default] = fixture(configuration(LAN));
	$dirs[] = $dir;
	$prompts = [];
	$ask = static function (string $prompt) use (&$prompts): string {
		$prompts[] = $prompt;
		return 'DEFAULT';
	};
	$menu = new FirewallRecovery($service, static fn(): string => $default->ensure()['message']);
	verifyActivation(FirewallRecovery::summary($service->status()) === 'PF disabled  No confirmed policy', 'Fresh summary is wrong.');
	$out = $menu->open($ask);
	verifyActivation(str_contains($prompts[0], 'Type DEFAULT') && str_contains($prompts[0], 'PF          disabled')
		&& str_starts_with($out, 'Default firewall policy confirmed ('), 'Console action 12 does not offer the baseline.');
	verifyActivation(preg_match('/\APF enabled  Policy [0-9a-f]{12} active and confirmed\z/', FirewallRecovery::summary($service->status())) === 1, 'Active summary is wrong.');
	$kernel->reset();
	verifyActivation(FirewallRecovery::summary($service->status()) === 'PF disabled  Confirmed policy not active', 'Cold summary is wrong.');
	$snapshot = ['hostname' => 'fs', 'firmware' => 'UEFI', 'uptime' => '0d 0h 1m', 'configuration' => 'Loaded', 'gateways' => [],
		'interfaces' => [], 'fleet' => null, 'firewall' => 'PF enabled  Policy 0123456789ab active and confirmed'];
	verifyActivation(str_contains((new ConsoleDashboard())->home($snapshot, 80, 24), 'Firewall  PF enabled  Policy 0123456789ab'), 'Overview omits the firewall line.');
	unset($snapshot['firewall']);
	verifyActivation(!str_contains((new ConsoleDashboard())->home($snapshot, 80, 24), 'Firewall  '), 'Overview invented a firewall line.');
} finally {
	foreach ($dirs as $dir) {
		cleanup($dir);
	}
}

echo "Default firewall baseline: LAN-only, LAN+WAN, WAN DHCP, IPv6, reassignment, idempotence, operator ownership, console and byte preservation checks passed.\n";
