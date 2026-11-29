<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use DOMDocument;
use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\ApplianceTopology;
use InvalidArgumentException;
use RuntimeException;

/**
 * What the guided installer collects besides the disks: name, time zone, DNS, the WAN and LAN interfaces and where the
 * WebUI listens. Without a LAN (`lan` null) the appliance has one interface, the 1.2 shape: a WAN whose static address may
 * have no gateway. The installer stores it as a private handoff file; the first boot checks the devices and applies it.
 */
final readonly class FirstBootSettings {
	public const int VERSION = 1;
	private const string HOSTNAME = '/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/D';
	private const string DOMAIN = '/\A(?=.{1,253}\z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z/D';
	private const string TIMEZONE = '/\A[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+){0,2}\z/D';
	private const string DEVICE = '/\A[a-z]{2,8}[0-9]{1,3}\z/D';
	private const array KEYS = ['version', 'hostname', 'domain', 'timezone', 'dns', 'wan', 'lan', 'webui'];

	/**
	 * @param list<string> $dns
	 * @param array{device: string, mode: string, address: ?string, prefix: ?int, gateway: ?string, ipv6: string} $wan
	 * @param ?array{device: string, address: string, prefix: int, dhcp: bool, from: ?string, to: ?string} $lan
	 * @param array{mode: string, port: int} $webui
	 */
	private function __construct(public string $hostname, public string $domain, public string $timezone, public array $dns,
		public array $wan, public ?array $lan, public array $webui) {}

	/** @param array<string, mixed> $input decoded JSON; missing optional values take the defaults of a home or small-office firewall */
	public static function fromArray(array $input): self {
		if (array_diff(array_keys($input), self::KEYS) !== [] || ($input['version'] ?? null) !== self::VERSION) {
			throw new InvalidArgumentException('Unknown first-boot settings version or field.');
		}
		$hostname = self::text($input['hostname'] ?? 'FreeSense', self::HOSTNAME, 'host name');
		$domain = self::text($input['domain'] ?? 'home.arpa', self::DOMAIN, 'domain');
		$timezone = self::text($input['timezone'] ?? 'Etc/UTC', self::TIMEZONE, 'time zone');
		$dns = $input['dns'] ?? [];
		if (!is_array($dns) || !array_is_list($dns) || count($dns) > 4) {
			throw new InvalidArgumentException('DNS servers are a list of up to four addresses.');
		}
		foreach ($dns as $server) {
			if (!is_string($server) || filter_var($server, FILTER_VALIDATE_IP) === false) {
				throw new InvalidArgumentException('A DNS server is not an address.');
			}
		}
		// Only an explicit `"lan": null` chooses one interface; a forgotten LAN is refused.
		if (!array_key_exists('lan', $input)) {
			throw new InvalidArgumentException('LAN settings are required; write "lan": null for a single-interface appliance.');
		}
		$w = $input['wan'] ?? null;
		$l = $input['lan'] ?? null;
		if (!is_array($w) || ($l !== null && !is_array($l)) || array_diff(array_keys($w), ['device', 'mode', 'address', 'prefix', 'gateway', 'ipv6']) !== []
			|| ($l !== null && array_diff(array_keys($l), ['device', 'address', 'prefix', 'dhcp', 'from', 'to']) !== [])) {
			throw new InvalidArgumentException('WAN settings are required, and LAN settings unless the appliance has one interface.');
		}
		$single = $l === null;
		$wan = ['device' => self::text($w['device'] ?? null, self::DEVICE, 'WAN device'), 'mode' => $w['mode'] ?? 'dhcp',
			'address' => $w['address'] ?? null, 'prefix' => $w['prefix'] ?? null, 'gateway' => $w['gateway'] ?? null, 'ipv6' => $w['ipv6'] ?? 'dhcp6'];
		$lan = $single ? null : ['device' => self::text($l['device'] ?? null, self::DEVICE, 'LAN device'), 'address' => $l['address'] ?? null,
			'prefix' => $l['prefix'] ?? null, 'dhcp' => $l['dhcp'] ?? true, 'from' => $l['from'] ?? null, 'to' => $l['to'] ?? null];
		if ($wan['device'] === ($lan['device'] ?? null)) {
			throw new InvalidArgumentException('WAN and LAN need different devices.');
		}
		if (!in_array($wan['mode'], ['dhcp', 'static'], true) || !in_array($wan['ipv6'], ['dhcp6', 'none'], true)) {
			throw new InvalidArgumentException('WAN mode is dhcp or static, IPv6 is dhcp6 or none.');
		}
		if ($wan['mode'] === 'static') {
			$wan['prefix'] = self::prefix($wan['prefix'], 1, 30, 'WAN prefix');
			$wan['address'] = self::v4($wan['address'], 'WAN address');
			// One interface may serve its local network only, without any gateway.
			if (!$single || $wan['gateway'] !== null) {
				$wan['gateway'] = self::v4($wan['gateway'], 'WAN gateway');
				if (self::network($wan['address'], $wan['prefix']) !== self::network($wan['gateway'], $wan['prefix'])) {
					throw new InvalidArgumentException('The WAN gateway is not on the WAN network.');
				}
				if ($wan['gateway'] === $wan['address']) {
					throw new InvalidArgumentException('The WAN gateway cannot be the WAN address.');
				}
			}
		} elseif ($wan['address'] !== null || $wan['prefix'] !== null || $wan['gateway'] !== null) {
			throw new InvalidArgumentException('A DHCP WAN takes no address.');
		}
		if ($single) {
			return new self($hostname, $domain, $timezone, $dns, $wan, null, self::webui($input['webui'] ?? null));
		}
		$lan['prefix'] = self::prefix($lan['prefix'], 8, 30, 'LAN prefix');
		$lan['address'] = self::v4($lan['address'], 'LAN address');
		$mask = self::mask($lan['prefix']);
		$host = ip2long($lan['address']) & ~$mask & 0xFFFFFFFF;
		if ($host === 0 || $host === (~$mask & 0xFFFFFFFF)) {
			throw new InvalidArgumentException('The LAN address cannot be the network or broadcast address.');
		}
		if ($wan['mode'] === 'static' && self::overlaps($wan['address'], $wan['prefix'], $lan['address'], $lan['prefix'])) {
			throw new InvalidArgumentException('The WAN and LAN networks overlap.');
		}
		if (!is_bool($lan['dhcp'])) {
			throw new InvalidArgumentException('The LAN DHCP switch is true or false.');
		}
		if ($lan['dhcp']) {
			[$lan['from'], $lan['to']] = self::range($lan);
		} elseif ($lan['from'] !== null || $lan['to'] !== null) {
			throw new InvalidArgumentException('A disabled LAN DHCP server takes no range.');
		}
		return new self($hostname, $domain, $timezone, $dns, $wan, $lan, self::webui($input['webui'] ?? null));
	}

	/** @return array{mode: string, port: int} */
	private static function webui(mixed $ui): array {
		$ui ??= ['mode' => 'enabled', 'port' => 443];
		if (!is_array($ui) || array_diff(array_keys($ui), ['mode', 'port']) !== [] || !in_array($ui['mode'] ?? 'enabled', ['enabled', 'disabled'], true)) {
			throw new InvalidArgumentException('WebUI mode is enabled or disabled.');
		}
		$port = $ui['port'] ?? 443;
		if (!is_int($port) || !PortRange::validPort($port) || in_array($port, [22, 53, 67, 68, 123, 8089], true)) {
			throw new InvalidArgumentException('Unsupported WebUI port.');
		}
		return ['mode' => $ui['mode'] ?? 'enabled', 'port' => $port];
	}

	public static function fromJson(string $json): self {
		if (strlen($json) > 8192) {
			throw new InvalidArgumentException('First-boot settings are too large.');
		}
		$data = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
		if (!is_array($data)) {
			throw new InvalidArgumentException('First-boot settings are not an object.');
		}
		return self::fromArray($data);
	}

	public function toJson(): string {
		return json_encode(['version' => self::VERSION, 'hostname' => $this->hostname, 'domain' => $this->domain, 'timezone' => $this->timezone,
			'dns' => $this->dns, 'wan' => $this->wan, 'lan' => $this->lan, 'webui' => $this->webui], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n";
	}

	/** @param ?callable(string): bool $present answers whether a network device exists on this machine */
	public function apply(string $xml, ?callable $present = null): string {
		foreach (array_filter([$this->wan['device'], $this->lan['device'] ?? null]) as $device) {
			if ($present !== null && !$present($device)) {
				throw new RuntimeException("The network device $device is not present.");
			}
		}
		$doc = ConfigurationDocument::parse($xml);
		$root = $doc->documentElement;
		$system = self::only($doc, $root, 'system');
		self::set($doc, $system, 'hostname', $this->hostname);
		self::set($doc, $system, 'domain', $this->domain);
		self::set($doc, $system, 'timezone', $this->timezone);
		foreach ($this->dns as $server) {
			$system->appendChild($doc->createElement('dnsserver', $server));
		}
		$interfaces = self::only($doc, $root, 'interfaces');
		while ($interfaces->firstChild !== null) {
			$interfaces->removeChild($interfaces->firstChild);
		}
		$wan = $interfaces->appendChild($doc->createElement('wan'));
		$wan->appendChild($doc->createElement('enable'));
		$wan->appendChild($doc->createElement('if', $this->wan['device']));
		if ($this->lan === null) {
			$wan->appendChild($doc->createElement(ApplianceTopology::MARKER));
		}
		// The System reads the WAN from ipaddr and upstream4: the word dhcp for both, or an address, prefix and gateway.
		if ($this->wan['mode'] === 'static') {
			$wan->appendChild($doc->createElement('ipaddr', (string)$this->wan['address']));
			$wan->appendChild($doc->createElement('subnet', (string)$this->wan['prefix']));
			if ($this->wan['gateway'] !== null) {
				$wan->appendChild($doc->createElement('upstream4', (string)$this->wan['gateway']));
			}
		} else {
			$wan->appendChild($doc->createElement('ipaddr', 'dhcp'));
			$wan->appendChild($doc->createElement('upstream4', 'dhcp'));
		}
		if ($this->wan['ipv6'] === 'dhcp6') {
			$wan->appendChild($doc->createElement('ipaddrv6', 'dhcp6'));
		}
		// The pinned setup wizard offers both Reserved Networks options checked for the WAN. A single interface is on the local
		// network: as the 1.2 console assignment without a LAN, it does not block private networks.
		if ($this->lan !== null) {
			$wan->appendChild($doc->createElement('blockpriv'));
		}
		$wan->appendChild($doc->createElement('blockbogons'));
		if ($this->lan !== null) {
			$this->addLan($doc, $interfaces);
		}
		// The 1.2 factory configuration enables the DNS Resolver: LAN clients get the firewall as their DNS server. A single
		// interface serves the appliance itself until the operator selects more.
		$unbound = self::only($doc, $root, 'unbound');
		if ($unbound->childElementCount === 0) {
			$unbound->appendChild($doc->createElement('enable'));
			$unbound->appendChild($doc->createElement('active_interface', $this->lan === null ? 'lo0' : 'lo0,lan'));
		}
		$ui = $root->appendChild($doc->createElement('lan_webui'));
		$ui->appendChild($doc->createElement('mode', $this->webui['mode']));
		$ui->appendChild($doc->createElement('port', (string)$this->webui['port']));
		return $doc->saveXML();
	}

	/** The LAN assignment and, when chosen, its DHCP server. */
	private function addLan(DOMDocument $doc, DOMElement $interfaces): void {
		$root = $doc->documentElement;
		$lan = $interfaces->appendChild($doc->createElement('lan'));
		$lan->appendChild($doc->createElement('enable'));
		$lan->appendChild($doc->createElement('if', $this->lan['device']));
		$lan->appendChild($doc->createElement('ipaddr', $this->lan['address']));
		$lan->appendChild($doc->createElement('subnet', (string)$this->lan['prefix']));
		if ($this->lan['dhcp']) {
			$dhcpd = $root->appendChild($doc->createElement('dhcpd'));
			$lanServer = $dhcpd->appendChild($doc->createElement('lan'));
			$lanServer->appendChild($doc->createElement('enable'));
			$range = $lanServer->appendChild($doc->createElement('range'));
			$range->appendChild($doc->createElement('from', (string)$this->lan['from']));
			$range->appendChild($doc->createElement('to', (string)$this->lan['to']));
		}
	}

	/** @param mixed $value */
	private static function text(mixed $value, string $pattern, string $label): string {
		if (!is_string($value) || preg_match($pattern, $value) !== 1) {
			throw new InvalidArgumentException("Invalid $label.");
		}
		return $value;
	}

	private static function v4(mixed $value, string $label): string {
		if (!is_string($value) || filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || long2ip((int)ip2long($value)) !== $value) {
			throw new InvalidArgumentException("Invalid $label.");
		}
		return $value;
	}

	private static function prefix(mixed $value, int $low, int $high, string $label): int {
		if (!is_int($value) || $value < $low || $value > $high) {
			throw new InvalidArgumentException("Invalid $label.");
		}
		return $value;
	}

	private static function mask(int $prefix): int {
		return (0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF;
	}

	private static function network(string $address, int $prefix): int {
		return ip2long($address) & self::mask($prefix);
	}

	private static function overlaps(string $a, int $pa, string $b, int $pb): bool {
		$shorter = min($pa, $pb);
		return self::network($a, $shorter) === self::network($b, $shorter);
	}

	/** @param array{address: string, prefix: int, from: ?string, to: ?string} $lan @return array{0: string, 1: string} */
	private static function range(array $lan): array {
		$mask = self::mask($lan['prefix']);
		$network = ip2long($lan['address']) & $mask;
		$broadcast = $network | (~$mask & 0xFFFFFFFF);
		if ($lan['from'] === null && $lan['to'] === null) {
			// Default pool: the upper part of the first 100 addresses, kept clear of the router address.
			$first = $network + min(100, max(2, intdiv($broadcast - $network, 2)));
			$last = min($broadcast - 1, $first + 99);
			if ($first > $last || (ip2long($lan['address']) >= $first && ip2long($lan['address']) <= $last)) {
				throw new InvalidArgumentException('The LAN network is too small for the default DHCP range.');
			}
			return [long2ip($first), long2ip($last)];
		}
		$from = self::v4($lan['from'], 'DHCP range start');
		$to = self::v4($lan['to'], 'DHCP range end');
		$f = ip2long($from);
		$t = ip2long($to);
		if ($f > $t || ($f & $mask) !== $network || ($t & $mask) !== $network || $f === $network || $t === $broadcast
			|| (ip2long($lan['address']) >= $f && ip2long($lan['address']) <= $t)) {
			throw new InvalidArgumentException('The DHCP range must be on the LAN network and must not include the LAN address.');
		}
		return [$from, $to];
	}

	private static function only(DOMDocument $doc, DOMElement $root, string $name): DOMElement {
		$found = [];
		foreach ($root->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				$found[] = $node;
			}
		}
		if (count($found) > 1) {
			throw new RuntimeException("Ambiguous $name section.");
		}
		return $found[0] ?? $root->appendChild($doc->createElement($name));
	}

	private static function set(DOMDocument $doc, DOMElement $parent, string $name, string $value): void {
		foreach (iterator_to_array($parent->childNodes) as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				$parent->removeChild($node);
			}
		}
		$parent->appendChild($doc->createElement($name, $value));
	}
}
