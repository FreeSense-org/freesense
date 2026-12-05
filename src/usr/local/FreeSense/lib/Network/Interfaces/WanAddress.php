<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/* Reconcile a single explicitly chosen IPv4 uplink and its default route. */
final readonly class WanAddress {
	public function __construct(
		private ConfigurationStore $store,
		private SnapshotCollector $collector = new SnapshotCollector(),
		private Closure $command = CommandOutput::read(...),
		private NetworkFacts $facts = new SystemInfo(),
		/** @var list<string> devices whose present address is about to be replaced */
		private array $releasing = [],
	) {}

	/** For a change that moves these devices in the same run: their present addresses are no overlap. */
	public function releasing(array $devices): self {
		return new self($this->store, $this->collector, $this->command, $this->facts, $devices);
	}

	/** Saved management values and a revision restricted to the WAN assignment and IPv4 policy. */
	public static function draft(DOMDocument $doc): array {
		$interfaces = self::child($doc->documentElement, 'interfaces', false);
		$wan = $interfaces === null ? null : self::child($interfaces, 'wan', false);
		$fields = [];
		foreach (['if', 'device', 'enable', 'disabled', 'ipaddr', 'subnet', 'upstream4', 'gateway'] as $name) {
			$field = $wan === null ? null : self::child($wan, $name, false);
			if ($field !== null && $field->childElementCount !== 0) {
				throw new InvalidArgumentException('Ambiguous WAN configuration.');
			}
			$fields[$name] = $field?->textContent;
		}
		$values = ['revision' => hash('sha256', json_encode($fields, JSON_THROW_ON_ERROR)),
			'device' => $fields['device'] ?? $fields['if'], 'mode' => null];
		$selection = self::validatedSettings($doc);
		if ($selection === null) {
			return $values;
		}
		[, $address, $prefix, $gateway] = $selection;
		$values['mode'] = $prefix === null ? 'dhcp' : 'static';
		if ($prefix !== null) {
			$values['cidr'] = "$address/$prefix";
			$values['gateway'] = $gateway;
		}
		return $values;
	}

	public function save(string $device, string $address, ?string $gateway = null): string {
		$this->store->editDocument(fn(DOMDocument $doc): array => $this->edit($doc, $device, $address, $gateway));
		return "Saved WAN $device IPv4 address and default gateway settings for next startup.";
	}

	/** Apply a draft to the caller's locked configuration document. */
	public function edit(DOMDocument $doc, string $device, string $address, ?string $gateway): array {
		if (!InterfaceBinding::validDevice($device)) {
			throw new InvalidField('device', 'Select a valid WAN interface name.');
		}
		try {
			[$address, $prefix] = LanAddress::parse($address);
		} catch (InvalidArgumentException) {
			throw new InvalidField('cidr', 'Enter a usable WAN IPv4 address with a prefix from 1 through 32.');
		}
		if ($prefix === null && $gateway !== null) {
			throw new InvalidArgumentException('DHCP obtains the default gateway from its lease.');
		}
		// A single-interface appliance may have no gateway at all (1.2); its address is then applied like an optional one.
		if ($prefix !== null && ($gateway !== null || !ApplianceTopology::of($doc)->single)) {
			self::checkGateway($address, $prefix, $gateway);
		}
		$interfaces = self::child($doc->documentElement, 'interfaces', true);
		$wan = self::child($interfaces, 'wan', true);
		if (!$wan->hasChildNodes()) {
			self::child($wan, 'if', true)->textContent = $device;
			self::child($wan, 'enable', true);
		}
		$binding = InterfaceBinding::forRole($doc, 'wan');
		if ($binding->device !== $device) {
			throw new InvalidField('device', 'The selected device differs from the current WAN assignment.');
		}
		$this->present($device, $address, $prefix);
		foreach (['ipaddr' => $address, 'subnet' => $prefix, 'upstream4' => $gateway ?? ($prefix === null ? 'dhcp' : null)] as $name => $value) {
			$binding->field($name);
			$element = self::child($wan, $name, $value !== null);
			if ($value === null) {
				$element?->remove();
			} else {
				$element->textContent = $value;
			}
		}
		return self::draft($doc);
	}

	public function apply(?Closure $stage = null): ?string {
		return $this->store->withLockedDocument(function (DOMDocument $doc) use ($stage): ?string {
			$selection = self::validatedSettings($doc);
			if ($selection === null) {
				return null;
			}
			[$device, $address, $prefix, $gateway] = $selection;

			\FreeSense\Firewall\GatewayRuleRoutes::requireWanOwners($this->store,$doc);
			$observed = $this->present($device, $address, $prefix);
			foreach ((new LinkApplier($this->command))->apply($doc, 'wan', $this->collector->collect()->devices) as $note) {
				$stage === null ? syslog(LOG_WARNING, 'freesense: ' . $note) : $stage($note);
			}
			$runtime = new Ipv4AddressRuntime('WAN', $this->collector, $this->command);
			$table = new IpDefaultRoute($this->command, facts: $this->facts);
			$route = $table->current();
			$dhcp = $runtime->dhcpRunning($device);
			// A selected default gateway or group owns the default route (DefaultGatewayRoute, which the gateway monitor keeps
			// current as DHCP leases come and go); WanAddress then only provides the first one on a static WAN.
			$selected = DefaultGatewaySelection::owned($doc, 4) !== null;
			if (!$selected && $route !== null && ($route['device'] !== $device || ($prefix === null ? !$dhcp : $route['gateway'] !== $gateway))) {
				throw new RuntimeException('Another IPv4 default route is already active. It was preserved.');
			}
			if ($prefix !== null && $observed !== [] && $observed !== [['address' => $address, 'prefix' => (int)$prefix]]) {
				throw new RuntimeException('The WAN has a different live address configuration.');
			}
			$client = $prefix === null ? Dhcp4ClientConfig::standard()->write($doc, 'wan', $device,
				(string)($this->collector->collect()->devices[$device]['mac'] ?? ''))['arguments'] : [];
			$runtime->apply($device, $address, $prefix, $prefix === null ? Dhcp4ClientSettings::withoutAlias($doc, 'wan', $observed) : $observed,
				$stage, $dhcp, $client);
			if ($prefix === null) {
				$route = $table->current();
				if (!$selected && $route !== null && $route['device'] !== $device) {
					throw new RuntimeException('The IPv4 default route does not use the selected DHCP uplink.');
				}
				$devices = $this->collector->collect()->devices;
				$observed = Dhcp4ClientSettings::withoutAlias($doc, 'wan', $devices[$device]['inet'] ?? []);
				if (($route === null && !$selected) || count($observed) !== 1 || $observed[0]['prefix'] === null) {
					return 'WAN DHCP client started. Still waiting for an IPv4 address and default route.';
				}
				self::checkLiveSubnets($devices, $device, $observed[0]['address'], $observed[0]['prefix']);
				if ($selected && ($route === null || $route['device'] !== $device)) {
					return 'WAN DHCP address observed. The default route follows the selected default gateway.';
				}
				self::checkGateway($observed[0]['address'], (string)$observed[0]['prefix'], $route['gateway']);
				return 'WAN DHCP IPv4 address and default route observed.';
			}
			if ($route === null) {
				if ($prefix === '32') {
					$table->addHostRoute($gateway, $device);
				}
				$table->addOnLink($gateway, $device);
			}
			if ($selected) {
				if ($table->current() === null) {
					throw new RuntimeException('WAN address configured. No IPv4 default route is present.');
				}
				return 'WAN IPv4 address applied. The default route follows the selected default gateway.';
			}
			if ($table->current() !== ['gateway' => $gateway, 'device' => $device]) {
				throw new RuntimeException('WAN address configured. The IPv4 default route could not be confirmed.');
			}
			return 'WAN IPv4 address and default route applied.';
		});
	}

	/** Verify an explicitly managed uplink immediately before enabling packet forwarding. */
	public static function assertReady(DOMDocument $doc, array $devices, Closure $command = CommandOutput::read(...),
		Closure $lease = WanLease::confirm(...), NetworkFacts $facts = new SystemInfo()): ?WanLease {
		$selection = self::validatedSettings($doc);
		if ($selection === null) {
			return null;
		}
		[$device, $address, $prefix, $gateway] = $selection;
		$inet = self::primaryEntries($devices, $device, $prefix);
		if ($prefix === null) {
			$inet = Dhcp4ClientSettings::withoutAlias($doc, 'wan', $inet);
		}
		$table = new IpDefaultRoute($command, facts: $facts);
		$route = $table->current();
		$selected = DefaultGatewaySelection::owned($doc, 4) !== null;
		if ($route === null || (!$selected && $route['device'] !== $device) || count($inet) !== 1 || ($inet[0]['prefix'] ?? null) === null) {
			throw new RuntimeException('IPv4 forwarding requires the configured WAN address and default route.');
		}
		self::checkLiveSubnets($devices, $device, $inet[0]['address'], $inet[0]['prefix']);
		if ($prefix === null) {
			if ((isset($devices[$device]['status']) && $devices[$device]['status'] !== 'active')
				|| $command(['/usr/sbin/service', 'dhclient', 'onestatus', $device])->exitCode !== 0) {
				throw new RuntimeException('The configured WAN DHCP client and link must be active.');
			}
			if ($selected && $route['device'] !== $device) {
				// The selected gateway or group currently routes through another uplink: no lease gateway to confirm here.
				return null;
			}
			self::checkGateway($inet[0]['address'], (string)$inet[0]['prefix'], $route['gateway']);
			$table->requireOnLink($route['gateway'], $device);
			return $lease($device, $inet[0]['address'], $inet[0]['prefix'], $route['gateway']);
		} elseif ($inet[0] !== ['address' => $address, 'prefix' => (int)$prefix] || (!$selected && $route['gateway'] !== $gateway)) {
			throw new RuntimeException('The active WAN address or gateway differs from the saved selection.');
		}
		return null;
	}

	private static function primaryEntries(array $devices, string $device, ?string $prefix): array {
		$addresses = $devices[$device]['inet'] ?? [];
		if ($prefix === null || count($addresses) < 2) return $addresses;
		$owned = VirtualIpReceipt::installed()->owned($devices);
		return array_values(array_filter($addresses, static fn(array $entry, int $index): bool => $index === 0
			|| !VirtualIpReceipt::recognizes($owned, $device, $entry), ARRAY_FILTER_USE_BOTH));
	}

	public static function validatedSettings(DOMDocument $doc): ?array {
		if ((new DOMXPath($doc))->query('/freesense/interfaces/wan/upstream4')->length === 0) {
			return null;
		}
		$binding = InterfaceBinding::forRole($doc, 'wan');
		$device = $binding->device;
		$prefix = $binding->field('subnet');
		[$address, $prefix] = LanAddress::parse(($binding->field('ipaddr') ?? '') . ($prefix === null ? '' : "/$prefix"));
		$gateway = $binding->field('upstream4');
		if ($prefix === null && $gateway !== 'dhcp') {
			throw new InvalidArgumentException('A DHCP WAN must obtain its gateway from the lease.');
		}
		if ($prefix !== null) {
			self::checkGateway($address, $prefix, $gateway);
		}
		self::checkCoexistence($doc, $address, $prefix);
		return [$device, $address, $prefix, $gateway];
	}

	private function present(string $device, ?string $address = null, ?string $prefix = null): array {
		$devices = $this->collector->collect()->devices;
		$nic = $devices[$device] ?? null;
		if ($nic === null || in_array('LOOPBACK', $nic['flags'], true)) {
			throw new InvalidField('device', 'Select a present, non-loopback WAN device.');
		}
		if ($prefix !== null) {
			self::checkLiveSubnets(array_diff_key($devices, array_flip($this->releasing)), $device, $address, (int)$prefix);
		}
		return self::primaryEntries($devices, $device, $prefix);
	}

	public static function checkGateway(string $address, string $prefix, ?string $gateway): void {
		if ($gateway === null || $gateway === $address || filter_var($gateway, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			throw new InvalidArgumentException('Enter a different usable WAN IPv4 gateway on the same link.');
		}
		// A /32 address (hosting and cloud WANs) has no other host on its subnet: its gateway is non-local and gets a host route.
		if ($prefix === '32') {
			$first = (int)explode('.', $gateway, 2)[0];
			if ($first === 0 || $first === 127 || $first >= 224) {
				throw new InvalidArgumentException('Enter a different usable WAN IPv4 gateway on the same link.');
			}
		} elseif (LanAddress::network("$address/$prefix") !== LanAddress::network("$gateway/$prefix")) {
			throw new InvalidArgumentException('The IPv4 gateway must be on the WAN subnet.');
		}
	}

	private static function checkCoexistence(DOMDocument $doc, string $address, ?string $prefix): void {
		// As 1.2, DHCP clients may run on any interface; only one of them takes the default route (DhcpDefaultRoute).
		$path = new DOMXPath($doc);
		if ($path->query('/freesense/interfaces/wan/gateway')->length > 0) {
			throw new InvalidArgumentException('Another IPv4 gateway selection is configured.');
		}
		DefaultGatewaySelection::owned($doc, 4);
		foreach ($path->query('/freesense/interfaces/*[not(self::wan)]/ipaddr') as $field) {
			if ($prefix !== null && filter_var($field->textContent, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
				$otherPrefix = $path->query('../subnet', $field);
				if ($otherPrefix->length !== 1) {
					throw new InvalidArgumentException('Another configured IPv4 subnet is ambiguous.');
				}
				[$other, $length] = LanAddress::parse($field->textContent . '/' . $otherPrefix->item(0)->textContent);
				self::checkOverlap($address, (int)$prefix, $other, (int)$length);
			}
		}
	}

	private static function checkLiveSubnets(array $devices, string $device, string $address, int $prefix): void {
		foreach ($devices as $name => $nic) {
			if ($name !== $device) {
				foreach ($nic['inet'] as $other) {
					if ($other['prefix'] === null) {
						throw new InvalidArgumentException('Cannot verify another live IPv4 subnet.');
					}
					self::checkOverlap($address, $prefix, $other['address'], $other['prefix']);
				}
			}
		}
	}

	/** Require two validated IPv4 interface addresses to have disjoint routed subnets. */
	public static function checkOverlap(string $address, int $prefix, string $other, int $length): void {
		$mask = -1 << (32 - min($prefix, $length));
		if ((ip2long($address) & $mask) === (ip2long($other) & $mask)) {
			throw new InvalidArgumentException('The WAN IPv4 subnet overlaps another interface.');
		}
	}

	private static function child(DOMElement $parent, string $name, bool $create): ?DOMElement {
		$matches = (new DOMXPath($parent->ownerDocument))->query("./$name", $parent);
		if ($matches->length > 1) {
			throw new InvalidArgumentException('Ambiguous WAN configuration.');
		}
		return $matches->item(0) ?? ($create ? $parent->appendChild($parent->ownerDocument->createElement($name)) : null);
	}

}
