<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Management\ManagementSources;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\SingleInterface;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Network\IpLiteral;
use FreeSense\System\Ssh\SshdSettings;
use InvalidArgumentException;
use RuntimeException;

/**
 * Write the datasource data of a cloud machine into the configuration. Pure: XML in, XML out. The result is checked by
 * compiling its firewall policy, so nothing that would leave the machine without one is saved. A machine with one card
 * becomes a single-interface appliance (SingleInterface): Secure Shell only, from the datasource's `management_cidrs` or
 * else private networks, and the WebUI off. The administrator has no password; SSH keys sign in (key only) and reach the
 * console menu, where a password is set for the WebUI.
 */
final class CloudConfiguration {
	/** A stored password hash that no password matches: the account exists, for its keys only. */
	public const string LOCKED = '*';

	/**
	 * @param array<string,CloudInterface> $roles from {@see RoleAssignment}
	 * @return array{xml:string,notes:list<string>}
	 * @throws CloudRefused
	 */
	public static function apply(string $xml, CloudMetadata $data, array $roles): array {
		// RoleAssignment makes the only card the WAN.
		$single = array_keys($roles) === ['wan'];
		if (!$single && !isset($roles['wan'], $roles['lan'])) {
			throw new CloudRefused('The datasource must leave one interface as WAN and one as LAN.');
		}
		$document = ConfigurationDocument::parse($xml);
		$root = $document->documentElement;
		$notes = [];
		$system = self::child($root, 'system');
		if ($data->hostname !== null) {
			self::set($system, 'hostname', $data->hostname);
		}
		if ($data->domain !== null) {
			self::set($system, 'domain', $data->domain);
		}
		if ($data->timezone !== null) {
			self::set($system, 'timezone', $data->timezone);
		}
		// The roles are stated, not guessed: the datasource maps them, or names the default route of a DHCP WAN.
		$stated = array_intersect($data->roles, ['wan', 'lan']) !== [] || (($roles['wan'] ?? null)?->dhcp4 === true && $roles['wan']->defaultRoute);
		self::interfaces($root, $roles, $stated, $notes);
		$servers = array_values(array_unique(array_merge(...array_values(array_map(static fn(CloudInterface $card): array => $card->dns, $roles)))));
		if ($servers !== []) {
			self::remove($system, 'dnsserver');
			foreach ($servers as $server) {
				$system->appendChild($document->createElement('dnsserver', $server));
			}
		}
		self::administrator($document, $data->sshKeys);
		// As on an installed system: LAN clients get the firewall as resolver, and the WebUI listens on the LAN. A single
		// interface serves the machine itself, and its WebUI stays off: it is also the uplink.
		$unbound = self::child($root, 'unbound');
		if ($unbound->childElementCount === 0) {
			$unbound->appendChild($document->createElement('enable'));
			$unbound->appendChild($document->createElement('active_interface', $single ? 'lo0' : 'lo0,lan'));
		}
		if ($single) {
			self::singleInterface($document, $roles['wan'], $data, $notes);
		} elseif ((new DOMXPath($document))->query('/freesense/lan_webui')->length === 0) {
			$ui = $root->appendChild($document->createElement('lan_webui'));
			$ui->appendChild($document->createElement('mode', 'enabled'));
			$ui->appendChild($document->createElement('port', '443'));
		}
		self::set(self::child($root, 'cloudinit'), 'instance_id', $data->instanceId);
		self::check($document);
		return ['xml' => self::serialize($document), 'notes' => $notes];
	}

	/**
	 * The one card as a single-interface appliance: its address stays DHCP (the pinned rule), and the automatic management
	 * permit takes only the datasource's `management_cidrs`, else the private networks. It is never opened to every source.
	 * @param list<string> $notes
	 */
	private static function singleInterface(DOMDocument $document, CloudInterface $card, CloudMetadata $data, array &$notes): void {
		if (array_any($card->addresses, static fn(string $address): bool => str_contains($address, ':')) && !$card->dhcp6 && !$card->slaac) {
			$notes[] = 'WAN: a static IPv6 address is not set up on a single-interface machine.';
		}
		SingleInterface::apply($document, (string)$card->device, 'dhcp');
		WebUiSettings::setMode($document, 'disabled');
		$networks = [];
		foreach ($data->managementCidrs as $network) {
			try {
				array_push($networks, ...ManagementSources::parse([$network]));
			} catch (InvalidArgumentException) {
				$notes[] = "management_cidrs: $network is not used. Only IPv4 networks with a prefix from /8 pass without a firewall rule.";
			}
		}
		if (count($networks) > ManagementSources::MAXIMUM) {
			throw new CloudRefused('A machine with one network interface takes at most ' . ManagementSources::MAXIMUM . ' management networks.');
		}
		WebUiSettings::setSources($document, $networks);
		$notes[] = $data->sshKeys === []
			? 'One network interface and no SSH keys: nothing is opened. Set up access from the console.'
			: 'One network interface: Secure Shell is accepted from ' . implode(', ', ManagementSources::of($document))
				. ' only. The WebUI stays off until it is enabled from the console.';
	}

	/**
	 * Keys that arrived after the instance was set up (late user data): add them to an administrator who has none.
	 * Nothing else changes. Returns null when there is nothing to add.
	 * @param list<string> $keys
	 */
	public static function lateKeys(string $xml, array $keys): ?string {
		$document = ConfigurationDocument::parse($xml);
		$user = self::user($document);
		if ($keys === [] || (new DOMXPath($document))->query('authorizedkeys[normalize-space()]', $user)->length > 0) {
			return null;
		}
		self::keys($document, $user, $keys);
		return self::serialize($document);
	}

	public static function instanceId(string $xml): ?string {
		$value = (new DOMXPath(ConfigurationDocument::parse($xml)))->evaluate('string(/freesense/cloudinit/instance_id)');
		return $value === '' ? null : $value;
	}

	/**
	 * @param array<string,CloudInterface> $roles
	 * @param list<string> $notes
	 */
	private static function interfaces(DOMElement $root, array $roles, bool $stated, array &$notes): void {
		$interfaces = self::child($root, 'interfaces');
		while ($interfaces->firstChild !== null) {
			$interfaces->removeChild($interfaces->firstChild);
		}
		foreach ($roles as $role => $card) {
			$entry = $interfaces->appendChild($root->ownerDocument->createElement($role));
			self::set($entry, 'enable', '');
			self::set($entry, 'if', (string)$card->device);
			$v4 = array_find($card->addresses, static fn(string $address): bool => !str_contains($address, ':'));
			$v6 = array_find($card->addresses, static fn(string $address): bool => str_contains($address, ':'));
			$label = strtoupper($role) . ' (' . $card->device . ')';
			if ($role === 'wan') {
				if ($card->dhcp4) {
					self::set($entry, 'ipaddr', 'dhcp');
					self::set($entry, 'upstream4', 'dhcp');
				} elseif ($v4 !== null && $card->gateway4 !== null) {
					self::address($entry, $v4, 'ipaddr', 'subnet');
					self::set($entry, 'upstream4', $card->gateway4);
				} elseif (!$card->dhcp6 && !$card->slaac && $v6 === null) {
					throw new CloudRefused("$label needs DHCP, or an address with its gateway.");
				}
			} elseif ($role === 'lan' && $card->dhcp4) {
				// The LAN passes management from every source, so it must not be the uplink by mistake.
				if (!$stated) {
					throw new CloudRefused("$label uses DHCP, but the datasource does not say which interface is the WAN. Give it a "
						. 'static IPv4 address, or name the roles in freesense.interfaces.');
				}
				self::set($entry, 'ipaddr', 'dhcp');
				$notes[] = "$label: DHCP. No DHCP server or outbound NAT is set up for this network.";
			} elseif ($v4 !== null && !$card->dhcp4) {
				if ($role === 'lan') {
					$prefix = (int)explode('/', $v4)[1];
					if ($prefix < 8 || $prefix > 30) {
						throw new CloudRefused("$label needs an IPv4 prefix from 8 through 30.");
					}
				}
				self::address($entry, $v4, 'ipaddr', 'subnet');
			} elseif ($role === 'lan') {
				throw new CloudRefused("$label needs a static IPv4 address or DHCP. The datasource gives neither.");
			} elseif ($card->dhcp4) {
				self::set($entry, 'ipaddr', 'dhcp');
			}
			if ($card->dhcp6) {
				if ($role === 'wan') {
					self::set($entry, 'ipaddrv6', 'dhcp6');
				}
			} elseif ($card->slaac) {
				if ($role === 'wan') {
					self::set($entry, 'ipaddrv6', 'slaac');
				}
			} elseif ($v6 !== null) {
				self::address($entry, $v6, 'ipaddrv6', 'subnetv6');
				if ($role === 'wan' && $card->gateway6 !== null) {
					self::set($entry, 'upstream6', $card->gateway6);
				}
			}
			if ($role !== 'wan' && ($card->dhcp6 || $card->slaac)) {
				$notes[] = "$label: DHCPv6 and SLAAC are set up on the WAN only; the interface gets no IPv6 address from the network.";
			}
			if ($role !== 'wan' && ($card->gateway4 !== null || $card->gateway6 !== null)) {
				$notes[] = "$label: its gateway is not set up; add it under System > Routing if it is needed.";
			}
			if ($card->mtu !== null) {
				$card->mtu <= 9000 ? self::set($entry, 'mtu', (string)$card->mtu) : $notes[] = "$label: an MTU above 9000 is not supported.";
			}
		}
	}

	private static function address(DOMElement $entry, string $cidr, string $field, string $bits): void {
		[$address, $prefix] = explode('/', $cidr);
		if (IpLiteral::parse($cidr) === null) {
			throw new CloudRefused('The datasource holds an invalid address.');
		}
		self::set($entry, $field, $address);
		self::set($entry, $bits, $prefix);
	}

	/**
	 * A new instance starts with the administrator's password locked (a cloned disk keeps no password of the original).
	 * @param list<string> $keys
	 */
	private static function administrator(DOMDocument $document, array $keys): void {
		$user = self::user($document);
		foreach (['bcrypt-hash', 'sha512-hash', 'md5-hash', 'password', 'authorizedkeys'] as $name) {
			self::remove($user, $name);
		}
		if ($keys !== []) {
			self::keys($document, $user, $keys);
		}
	}

	/** @param list<string> $keys */
	private static function keys(DOMDocument $document, DOMElement $user, array $keys): void {
		self::set($user, 'authorizedkeys', base64_encode(implode("\n", $keys) . "\n"));
		if ((new DOMXPath($document))->query('bcrypt-hash', $user)->length === 0) {
			self::set($user, 'bcrypt-hash', self::LOCKED);
		}
		$ssh = self::child(self::child($document->documentElement, 'system'), 'ssh');
		// The value the SSH owners write: the anti-lockout permit reads it.
		self::set($ssh, 'enable', 'enabled');
		self::set($ssh, 'sshdkeyonly', SshdSettings::KEY_ONLY);
	}

	private static function user(DOMDocument $document): DOMElement {
		$users = (new DOMXPath($document))->query('/freesense/system/user[uid="0"]');
		$user = $users->item(0);
		if ($users->length !== 1 || !$user instanceof DOMElement) {
			throw new RuntimeException('The configuration has no single administrator.');
		}
		return $user;
	}

	/** The owners that apply the configuration at boot must accept it, and its firewall policy must compile. */
	private static function check(DOMDocument $document): void {
		try {
			$path = new DOMXPath($document);
			$address = $path->evaluate('string(/freesense/interfaces/lan/ipaddr)');
			if (!ApplianceTopology::of($document)->single && $address !== 'dhcp') {
				LanAddress::parse($address . '/' . $path->evaluate('string(/freesense/interfaces/lan/subnet)'));
			}
			WanAddress::validatedSettings($document);
			SavedCandidate::fromDocument($document);
		} catch (InvalidArgumentException | \DomainException $error) {
			throw new CloudRefused('The datasource network settings cannot be used: ' . $error->getMessage());
		}
	}

	private static function serialize(DOMDocument $document): string {
		$xml = $document->saveXML();
		if (!is_string($xml)) {
			throw new RuntimeException('Could not serialize the configuration.');
		}
		return $xml;
	}

	private static function child(DOMElement $parent, string $name): DOMElement {
		foreach ($parent->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				return $node;
			}
		}
		return $parent->appendChild($parent->ownerDocument->createElement($name));
	}

	private static function set(DOMElement $parent, string $name, string $value): void {
		$node = self::child($parent, $name);
		$node->textContent = $value;
	}

	private static function remove(DOMElement $parent, string $name): void {
		foreach (iterator_to_array($parent->childNodes) as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				$parent->removeChild($node);
			}
		}
	}
}
