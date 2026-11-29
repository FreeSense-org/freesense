<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\IpLiteral;
use Closure;
use DOMElement;
use DOMXPath;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/* Own the installed LAN IPv4 policy and its application after FreeBSD netif. */
final readonly class LanAddress {
	public function __construct(
		private ConfigurationStore $store,
		private SnapshotCollector $collector = new SnapshotCollector(),
		private Closure $command = CommandOutput::read(...),
	) {}

	public function save(string $answer): string {
		[$address, $prefix] = self::parse(trim($answer));
		$message = '';
		$this->store->update(function (string $xml) use ($address, $prefix, &$message): string {
			$doc = ConfigurationDocument::parse($xml);
			$path = new DOMXPath($doc);
			[$lan, $device, $observed] = $this->assigned($path);
			foreach (['ipaddr' => $address, 'subnet' => $prefix] as $field => $value) {
				$old = self::child($lan, $field);
				if ($value === null) {
					$old?->remove();
				} else {
					$element = $old ?? $lan->appendChild($doc->createElement($field));
					$element->textContent = $value;
				}
			}
			WanAddress::validatedSettings($doc);
			$choice = $prefix === null ? 'DHCP' : "$address/$prefix";
			$message = "Saved $choice for LAN $device at next startup. " . self::observation($observed);
			return $doc->saveXML();
		});
		return $message;
	}

	public function apply(?Closure $stage = null): ?string {
		$path = new DOMXPath($this->store->document());
		if ($path->query('/freesense/interfaces/lan/ipaddr')->length === 0) {
			return null;
		}
		[$lan, $device, $observed] = $this->assigned($path);
		$address = self::child($lan, 'ipaddr')?->textContent ?? '';
		$prefix = self::child($lan, 'subnet')?->textContent;
		[$address, $prefix] = self::parse($address . ($prefix === null ? '' : '/' . $prefix));
		WanAddress::validatedSettings($path->document);
		foreach ((new LinkApplier($this->command))->apply($path->document, 'lan', $this->collector->collect()->devices) as $note) {
			$stage === null ? syslog(LOG_WARNING, 'freesense: ' . $note) : $stage($note);
		}
		$client = $prefix === null ? Dhcp4ClientConfig::standard()->write($path->document, 'lan', $device,
			(string)($this->collector->collect()->devices[$device]['mac'] ?? ''))['arguments'] : [];
		return (new Ipv4AddressRuntime('LAN', $this->collector, $this->command))->apply($device, $address, $prefix, $observed, $stage, null, $client);
	}

	private function assigned(DOMXPath $path): array {
		$nodes = $path->query('/freesense/interfaces/lan');
		$lan = $nodes->item(0);
		if ($nodes->length !== 1 || !$lan instanceof DOMElement || self::child($lan, 'enable') === null) {
			throw new RuntimeException('Assign and enable one LAN interface first.');
		}
		$device = self::child($lan, 'device')?->textContent ?? self::child($lan, 'if')?->textContent ?? '';
		$current = $this->collector->collect()->devices[$device] ?? null;
		if (!SnapshotCollector::validDevice($device) || $current === null || in_array('LOOPBACK', $current['flags'], true)) {
			throw new RuntimeException('The assigned LAN must be a present, non-loopback interface.');
		}
		if (in_array($device, InterfaceBinding::otherDevices($path, 'lan'), true)) {
			throw new RuntimeException('The LAN device is also assigned to another interface.');
		}
		return [$lan, $device, $current['inet']];
	}

	private static function child(DOMElement $parent, string $name): ?DOMElement {
		$found = null;
		foreach ($parent->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				if ($found !== null || $node->childElementCount !== 0) {
					throw new RuntimeException('Ambiguous LAN configuration.');
				}
				$found = $node;
			}
		}
		return $found;
	}

	public static function parse(string $input): array {
		if (strcasecmp($input, 'DHCP') === 0) {
			return ['dhcp', null];
		}
		$literal = IpLiteral::parse($input);
		if ($literal?->version() !== 4 || $literal->prefix === null || $literal->prefix === 0) {
			throw new InvalidArgumentException('Enter DHCP or an IPv4 address with a prefix from 1 through 32.');
		}
		[$address, $prefix] = explode('/', $input);
		$number = ip2long($address);
		$hostMask = (1 << (32 - (int)$prefix)) - 1;
		$host = $number & $hostMask;
		if (!$literal->isIpv4Unicast() || ((int)$prefix < 31 && ($host === 0 || $host === $hostMask))) {
			throw new InvalidArgumentException('Enter a usable unicast LAN host address.');
		}
		return [$address, $prefix];
	}

	public static function network(string $addressWithPrefix): string {
		[$host, $length] = self::parse($addressWithPrefix);
		if ($length === null) {
			throw new InvalidArgumentException('A static IPv4 address and prefix are required.');
		}
		$network = long2ip(ip2long($host) & (-1 << (32 - (int)$length)));
		return "$network/$length";
	}

	/** Test a peer against a canonical subnet produced by network(), including usable host boundaries. */
	public static function isHostOnNetwork(string $host, string $network): bool {
		$prefix = strrchr($network, '/');
		try {
			return $prefix !== false && self::network($host . $prefix) === $network;
		} catch (InvalidArgumentException) {
			return false;
		}
	}

	/** Check a policy's source subnet against the IPv4 addresses on one observed link. */
	public static function hasSourceNetwork(array $addresses, string $network): bool {
		foreach ($addresses as $address) {
			if (!is_int($address['prefix'])) {
				continue;
			}
			try {
				if (self::network($address['address'] . '/' . $address['prefix']) === $network) {
					return true;
				}
			} catch (InvalidArgumentException) {
				continue;
			}
		}
		return false;
	}

	private static function observation(array $addresses): string {
		$values = [];
		foreach ($addresses as $entry) {
			$values[] = $entry['address'] . ($entry['prefix'] === null ? '' : '/' . $entry['prefix']);
		}
		return $values === [] ? 'No IPv4 address observed yet.' : 'Observed IPv4 ' . implode(', ', $values) . '.';
	}
}
