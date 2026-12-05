<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Auth\Accounts\ConfigurationReplacement;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Installer\FirstBootSettings;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\System\SetupGuide\ManagementAddressGuard;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use InvalidArgumentException;
use RuntimeException;

/**
 * The factory configuration (pinned reset_factory_defaults): WAN by DHCP, LAN 192.168.1.1/24 with its DHCP server and
 * DNS Resolver, the default firewall rules and one administrator. 2.0 has no default password, so the operator gives
 * the new one: the reset appliance is never left without a way to sign in. The previous configuration stays in the
 * private history, and the settings take effect at the next start.
 */
final readonly class FactoryReset {
	public const string LAN_ADDRESS = '192.168.1.1';
	private const string PHYSICAL = '/\A(?!(?:lo|pflog|pfsync|enc|gif|gre|bridge|lagg|vlan|tun|tap|wg|ovpn|ipsec|ppp|pppoe|pptp|l2tp|stf|epair)[0-9])[a-z]{2,8}[0-9]{1,3}\z/D';

	public function __construct(private ConfigurationStore $store, private ?ConfigurationReplacement $replacement = null) {}

	/**
	 * Keep the WAN and LAN ports that are assigned and present; otherwise the first two ports of the system. A single-interface
	 * appliance stays with the WAN alone (`lan` null). A router that shows only one port (a failed or missing card) is refused:
	 * a reset never turns it into a single appliance. Without any readable assignment one port means a single appliance.
	 * @param list<string> $ports present network ports
	 * @return array{wan:string,lan:?string}
	 */
	public function ports(array $ports): array {
		$physical = array_values(array_filter($ports, static fn(string $port): bool => preg_match(self::PHYSICAL, $port) === 1));
		$assigned = [];
		try {
			$path = new \DOMXPath($this->store->document());
			foreach (['wan', 'lan'] as $role) {
				$assigned[$role] = trim((string)$path->evaluate("string(/freesense/interfaces/$role/if)"));
			}
		} catch (InvalidArgumentException) {
			// A damaged configuration is a reason to reset: choose from the ports.
		}
		if (count($assigned) === 2 && $assigned['wan'] !== $assigned['lan'] && array_diff($assigned, $physical) === []) {
			return $assigned;
		}
		if ($physical === []) {
			throw new RuntimeException('A factory reset needs a network port.');
		}
		try {
			$single = ApplianceTopology::of($this->store->document())->single;
		} catch (InvalidArgumentException) {
			$single = false;
		}
		if ($single && in_array($assigned['wan'] ?? '', $physical, true)) {
			return ['wan' => $assigned['wan'], 'lan' => null];
		}
		if (count($physical) < 2) {
			if (!$single && ($assigned['lan'] ?? '') !== '') {
				throw new RuntimeException('A factory reset needs two network ports, one for the WAN and one for the LAN. Check the '
					. 'missing network card, or choose a single-interface appliance with console option 1 first.');
			}
			return ['wan' => $physical[0], 'lan' => null];
		}
		return ['wan' => $physical[0], 'lan' => $physical[1]];
	}

	/** The factory document for these ports with the administrator's bcrypt hash and the default firewall rules. */
	public static function configuration(string $wan, ?string $lan, string $adminHash, ?string $workDirectory = null): string {
		$settings = FirstBootSettings::fromArray(['version' => FirstBootSettings::VERSION, 'hostname' => 'FreeSense', 'domain' => 'home.arpa',
			'wan' => ['device' => $wan], 'lan' => $lan === null ? null : ['device' => $lan, 'address' => self::LAN_ADDRESS, 'prefix' => 24]]);
		$xml = AdministratorAccount::withHash($settings->apply(ConfigurationStore::INITIAL_XML), $adminHash);
		// The rules are written by their ordinary owner into a scratch store, so they have its form and identifiers.
		$directory = ($workDirectory ?? sys_get_temp_dir()) . '/fs-factory-' . bin2hex(random_bytes(8));
		if (!mkdir($directory, 0700)) {
			throw new RuntimeException('Cannot prepare the factory configuration.');
		}
		try {
			$scratch = new ConfigurationStore($directory);
			$scratch->save($xml);
			$policy = new StoredPolicy($scratch);
			$policy->replace($policy->read()['revision'],
				array_map(static fn(array $rule): array => ['enabled' => true] + $rule, DefaultPolicy::rules($scratch->document())));
			return $scratch->read();
		} finally {
			foreach (array_diff((array)scandir($directory), ['.', '..']) as $file) {
				unlink("$directory/$file");
			}
			rmdir($directory);
		}
	}

	/** Replace the configuration; the next start builds the firewall from it, never from the earlier policy. @return list<string> warnings */
	public function apply(string $xml, ?callable $authorize = null): array {
		return ($this->replacement ?? ConfigurationReplacement::standard($this->store))->replace(static function (string $current) use ($xml, $authorize): string {
			if ($authorize !== null) $authorize(ConfigurationDocument::parse($current));
			return $xml;
		},
			function (): void {
				ImportedConfiguration::requestRebuild($this->store->directory);
				// A reset appliance is unconfigured again, and nothing of an earlier address change is left to undo.
				(new SetupGuideMarker($this->store->directory))->mark();
				(new ManagementAddressGuard($this->store->directory))->discard();
				// What an import kept belongs to the replaced appliance.
				foreach ([ImportedConfiguration::ORIGINAL, ImportedConfiguration::REPORT] as $file) {
					if (is_file($this->store->directory . '/' . $file)) {
						unlink($this->store->directory . '/' . $file);
					}
				}
			});
	}
}
