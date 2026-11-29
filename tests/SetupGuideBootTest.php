<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * A LAN address the Setup Guide changes takes effect at the next start: boot must not restore the policy confirmed for the old
 * address. The guide's own staging, the real journal, compiler, default policy and boot guard run; only PF is a stand-in.
 * The order is that of `freesense-routing start` followed by `guard`.
 */

use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Installer\FirstBootSettings;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\System\SetupGuide\ManagementAddressGuard;
use FreeSense\System\SetupGuide\SetupGuide;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function bootCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$collector = IfconfigFixture::collector(static fn(): string => implode("\n", [
	'em0: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:01", "\tinet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255",
	'em1: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:02", "\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255",
]));
$devices = $collector->collect()->devices;

/**
 * @param ?list<array<string,mixed>> $rules operator rules applied before the guide runs; null keeps the default policy
 * @param array<string,mixed> $change the guide's answers that differ
 */
$scenario = static function (string $name, ?array $rules, array $change) use ($collector, $devices): array {
	$dir = sys_get_temp_dir() . '/freesense-guide-boot-' . bin2hex(random_bytes(6));
	mkdir($dir, 0700);
	try {
		$store = new ConfigurationStore($dir);
		$settings = FirstBootSettings::fromArray(['version' => FirstBootSettings::VERSION, 'hostname' => 'FreeSense', 'domain' => 'home.arpa',
			'wan' => ['device' => 'em0'], 'lan' => ['device' => 'em1', 'address' => '192.168.1.1', 'prefix' => 24]]);
		$store->save(AdministratorAccount::withHash($settings->apply(ConfigurationStore::INITIAL_XML), password_hash('synthetic', PASSWORD_BCRYPT, ['cost' => 10])));
		$kernel = new TestPacketFilter();
		$fallback = new FallbackFirewall($dir, static function (string $text) use ($kernel): void {
			$kernel->native = $kernel->nativeForText($text);
		}, static fn(): array => $kernel->native);
		$journal = new ActivationJournal($dir);
		// The DHCP lease of the WAN, which an incoming rule's return path is built from.
		$observe = static function (): WanLease {
			$text = "lease {\n  interface \"em0\";\n  fixed-address 198.51.100.10;\n  option subnet-mask 255.255.255.0;\n"
				. "  option routers 198.51.100.1;\n  expire " . gmdate('w Y/m/d H:i:s', time() + 600) . ";\n}";
			return WanLease::observation($text, 'em0', '198.51.100.10', 24, '198.51.100.1', time());
		};
		$service = static fn(): PolicyActivation => new PolicyActivation($store, $journal, $kernel, $observe, fallback: $fallback);
		$default = static fn(): DefaultPolicy => new DefaultPolicy($store, $service());
		bootCheck($default()->ensure()['state'] === 'confirmed', "$name: no first policy.");
		if ($rules !== null) {
			$policy = new StoredPolicy($store);
			$saved = $policy->read();
			$policy->replace($saved['revision'], [...$saved['rules'], ...$rules]);
			$engine = $service();
			$engine->apply($engine->status()['configured_sha256']);
		}
		$before = $journal->read()['current']['candidate']->text;
		bootCheck(str_contains($before, '192.168.1.1'), "$name: the management permit names the first LAN address: $before");

		$previous = ManagementAddressGuard::sections($store->document(), SetupGuide::APPLIANCE_SECTIONS);
		$first = $store->read();
		$guide = new SetupGuide();
		$answers = $change + $guide->current($store->document(), $devices)['answers'];
		$result = $store->editDocument(static fn(DOMDocument $doc): array => $guide->stage($doc, $answers, 'review', $devices, new WanAddress($store, $collector)));
		bootCheck($result['restart'] && $result['moves'], "$name: not a change for the next start: " . json_encode($result));

		$guard = new ManagementAddressGuard($dir);
		$guard->record(array_intersect_key($previous, array_flip($result['sections'])), $store->document(), null, null);

		$boot = static function () use ($name, $kernel, $default, $service, $store, $fallback, $journal, $observe): array {
		// The restart: PF is cold.
		$kernel->reset();
		$ensured = $default()->ensure();
		try {
			$service()->recover();
		} catch (DomainException | InvalidArgumentException) {
			// freesense-routing start fails here; the guard that always follows it decides what is loaded.
		}
		$guarded = (new BootGuard($store, $service(), $fallback, static function (): void {}, static fn(): ?array => null))->ensure();
		$status = $service()->status();
		bootCheck($kernel->native['enabled'] && !$kernel->native['empty'], "$name: PF is off.");
		bootCheck($status['active_sha256'] !== null && $status['active_sha256'] === $status['configured_sha256'],
			"$name: boot did not load the saved settings: " . json_encode([$ensured, $guarded]));
		$after = $journal->read()['current']['candidate']->text;
		bootCheck($after === SavedCandidate::fromDocument($store->document(), observe: $observe)->text, "$name: the confirmed rules are not those of the saved settings.");
		return [$after, $ensured['state'], $guarded['state']];
		};
		$loaded = $boot();

		// Nobody keeps the settings: the previous network sections return, and the next start loads their rules again.
		bootCheck($guard->arm($store->document(), 1000), "$name: the guard did not arm after the boot rebuild.");
		bootCheck($guard->restore($store), "$name: nothing was restored.");
		bootCheck(ManagementAddressGuard::sections($store->document(), $result['sections']) === ManagementAddressGuard::sections(
			ConfigurationDocument::parse($first), $result['sections']), "$name: the previous network sections did not return.");
		[$restored] = $boot();
		bootCheck(str_contains($restored, 'to 192.168.1.1 port 443') && !str_contains($restored, '10.0.0.1'), "$name: after the rollback: $restored");
		return $loaded;
	} finally {
		foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
			if (is_file($entry)) {
				unlink($entry);
			}
		}
		@rmdir($dir);
	}
};

// The default policy follows the new LAN address and network.
[$text, , ] = $scenario('default policy', null, ['lan_ip' => '10.0.0.1']);
bootCheck(str_contains($text, 'to 10.0.0.1 port 443') && !str_contains($text, '192.168.1.'), 'The old LAN address stayed: ' . $text);

// An operator's own policy is rebuilt from the saved configuration, with the operator's rule.
[$text, , $guarded] = $scenario('operator policy', [['enabled' => true, 'action' => 'pass', 'source' => '203.0.113.9', 'destination' => 'any']], ['lan_ip' => '10.0.0.1']);
bootCheck($guarded === 'rebuilt' && str_contains($text, 'to 10.0.0.1 port 443') && str_contains($text, '203.0.113.9') && !str_contains($text, '192.168.1.'),
	'The operator policy did not follow the LAN: ' . $text);

// The same with an incoming rule on the DHCP WAN, whose recovery takes the lease path.
[$text, , $guarded] = $scenario('incoming WAN rule', [['enabled' => true, 'interface' => 'wan', 'action' => 'pass', 'protocol' => 'tcp',
	'destination_port' => 8443, 'source' => 'any', 'destination' => 'any']], ['lan_ip' => '10.0.0.1']);
bootCheck(str_contains($text, 'to 10.0.0.1 port 443') && str_contains($text, '8443') && !str_contains($text, 'to 192.168.1.1 '),
	'The policy with an incoming rule did not follow the LAN: ' . $guarded . ' ' . $text);

// A router that became a single-interface appliance: only the single-interface permit, on the port that stays.
[$text, , ] = $scenario('appliance switch', null, ['mode' => 'appliance', 'confirm_removal' => true]);
bootCheck(str_contains($text, 'pass in quick on em1 inet proto tcp from 192.168.0.0/16 to 192.168.1.1 port 443')
	&& !str_contains($text, 'nat on') && !str_contains($text, 'on em0'), 'The appliance policy: ' . $text);

echo "Setup Guide boot: a moved LAN and a single-interface switch are loaded by the next start.\n";
