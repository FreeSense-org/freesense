<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\SetupGuide;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Auth\Accounts\PasswordPolicy;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Management\ManagementSources;
use FreeSense\Management\WebUiSettings;
use FreeSense\Management\WebUiState;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceSettings;
use FreeSense\Network\Interfaces\SingleInterface;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\System\DnsGatewayCatalog;
use FreeSense\System\GeneralSettings;
use FreeSense\System\GeneralSettingsEditor;
use DomainException;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The questions of the Setup Guide (1.2 setup wizard) and what their answers change. It holds no rules of its own: General Setup,
 * the interface page, the PPP links, the single-interface switch, the DHCP server and the password policy validate and write,
 * here on whatever document the caller gives (a copy to check one step, the locked configuration to finish). Only a section
 * whose answers differ from the saved values is touched.
 */
final readonly class SetupGuide {
	/** The steps with answers, in order. `review` stages everything. */
	public const array STEPS = ['basics', 'time', 'wan', 'lan', 'password', 'review'];
	public const array WAN_TYPES = ['static', 'dhcp', 'pppoe', 'pptp'];
	/** A WAN type the guide cannot ask about (L2TP, PPP, none) stays as it is. */
	public const string KEEP = 'keep';
	/** Router / firewall (WAN and LAN) or a single-interface appliance (ApplianceTopology: the WAN only). */
	public const array MODES = ['router', 'appliance'];
	/** The configuration sections a router answer can change, and those a switch to a single interface can change. */
	public const array ROUTER_SECTIONS = ['interfaces', 'dhcpd', 'ppps'];
	public const array APPLIANCE_SECTIONS = ['interfaces', 'dhcpd', 'dhcpdv6', 'ppps', 'nat', 'port_forwards', 'one_to_one', 'shaper', 'dnshaper',
		'ezshaper', 'lan_management', 'virtualip', 'firewall', 'unbound'];
	private const string NOT_PORTS = '/\A(?:lo|pflog|pfsync|enc|gif|gre|bridge|lagg|tun|tap|wg|ovpn|ipsec|ppp|pppoe|pptp|l2tp|stf|epair)[0-9]/';

	private const array GENERAL = ['hostname', 'domain', 'dns_primary', 'dns_secondary', 'dns_allow_override', 'dns_resolution', 'timeserver', 'timezone'];
	private const array WAN_COMMON = ['wan_type', 'wan_mac', 'wan_mtu', 'wan_mss', 'wan_blockpriv', 'wan_blockbogons'];
	private const array WAN_BY_TYPE = [
		'static' => ['wan_ip', 'wan_subnet', 'wan_gateway'],
		'dhcp' => ['wan_dhcphostname'],
		'pppoe' => ['pppoe_username', 'pppoe_password', 'pppoe_service', 'pppoe_ondemand', 'pppoe_idle'],
		'pptp' => ['pptp_username', 'pptp_password', 'pptp_localip', 'pptp_localsubnet', 'pptp_remoteip', 'pptp_ondemand', 'pptp_idle'],
		self::KEEP => [],
	];
	private const array LAN = ['lan_type', 'lan_ip', 'lan_subnet'];
	private const array APPLIANCE = ['appliance_device', 'appliance_type', 'appliance_ip', 'appliance_subnet', 'appliance_gateway'];

	public function __construct(private GeneralSettingsEditor $general = new GeneralSettingsEditor(),
		private InterfaceSettings $interfaces = new InterfaceSettings(), private PasswordPolicy $passwords = new PasswordPolicy()) {}

	/**
	 * The saved values as answers (never a password) and the facts the guide shows beside them.
	 * @param array<string,array<string,mixed>> $devices observed ports
	 * @return array{answers:array<string,string|bool>,facts:array<string,mixed>}
	 */
	public function current(DOMDocument $doc, array $devices): array {
		$general = GeneralSettings::fromDocument($doc);
		$answers = ['hostname' => $general->hostname, 'domain' => $general->domain,
			'dns_primary' => ($general->dnsServers[0] ?? null)?->address ?? '', 'dns_secondary' => ($general->dnsServers[1] ?? null)?->address ?? '',
			'dns_allow_override' => $general->dnsAllowOverride, 'dns_resolution' => $general->dnsResolution,
			'timeserver' => implode(' ', $general->timeServers->hosts), 'timezone' => $general->timezone];
		$wan = $this->interface($doc, 'wan', $devices);
		$ppp = $wan['ppp'] ?? null;
		$type = in_array($wan['type'] ?? '', self::WAN_TYPES, true) ? $wan['type'] : self::KEEP;
		[$wanIp, $wanSubnet] = array_pad(explode('/', (string)($wan['cidr'] ?? ''), 2), 2, '');
		$pick = static fn(string $for, string $name, mixed $default = ''): mixed => $type === $for ? ($ppp[$name] ?? $default) : $default;
		$answers += ['wan_type' => $type, 'wan_mac' => $wan['linkSettings']['spoofmac'] ?? '', 'wan_mtu' => $wan['linkSettings']['mtu'] ?? '',
			'wan_mss' => $wan['linkSettings']['mss'] ?? '', 'wan_blockpriv' => $wan['blockpriv'] ?? false,
			'wan_blockbogons' => $wan['blockbogons'] ?? false, 'wan_ip' => $wanIp, 'wan_subnet' => $wanSubnet === '' ? '24' : $wanSubnet,
			'wan_gateway' => $wan['gateway'] ?? '', 'wan_dhcphostname' => (string)($wan['dhcp4']['dhcphostname'] ?? ''),
			'pppoe_username' => $pick('pppoe', 'username'), 'pppoe_password' => '', 'pppoe_service' => $pick('pppoe', 'provider'),
			'pppoe_ondemand' => (bool)$pick('pppoe', 'ondemand', false), 'pppoe_idle' => $pick('pppoe', 'idletimeout'),
			'pptp_username' => $pick('pptp', 'username'), 'pptp_password' => '', 'pptp_localip' => $pick('pptp', 'localip'),
			'pptp_localsubnet' => $pick('pptp', 'subnet') === '' ? '31' : $pick('pptp', 'subnet'), 'pptp_remoteip' => $pick('pptp', 'gateway'),
			'pptp_ondemand' => (bool)$pick('pptp', 'ondemand', false), 'pptp_idle' => $pick('pptp', 'idletimeout')];
		$lan = $this->interface($doc, 'lan', $devices);
		[$lanIp, $lanSubnet] = array_pad(explode('/', (string)($lan['cidr'] ?? ''), 2), 2, '');
		$lanType = in_array($lan['type'] ?? '', ['static', 'dhcp'], true) ? $lan['type'] : self::KEEP;
		$answers += ['lan_type' => $lanType, 'lan_ip' => $lanIp, 'lan_subnet' => $lanSubnet === '' ? '24' : $lanSubnet];
		$single = ApplianceTopology::of($doc)->single;
		$answers = ['mode' => $single ? 'appliance' : 'router', 'confirm_removal' => false] + $answers + $this->appliance($single, $wan, $lan);
		$ports = array_values(array_filter(array_keys($devices), static fn(string $name): bool => preg_match(self::NOT_PORTS, $name) !== 1));
		// An appliance may already run on a lagg or bridge: it stays offered, or its address could not be changed here.
		if ($single && isset($devices[$answers['appliance_device']]) && !in_array($answers['appliance_device'], $ports, true)) {
			$ports[] = $answers['appliance_device'];
		}
		return ['answers' => $answers, 'facts' => [
			'single' => $single, 'removes' => $single ? [] : SingleInterface::removes($doc),
			'ports' => $ports,
			'sources' => ManagementSources::of($doc),
			'hasWan' => $wan !== null, 'hasLan' => $lan !== null,
			'wanDevice' => $wan === null ? '' : ($ppp['port'] ?? $wan['device']), 'lanDevice' => $lan['device'] ?? '',
			'wanType' => $wan['type'] ?? '', 'lanType' => $lan['type'] ?? '',
			'pppoeStored' => $type === 'pppoe' && ($ppp['hasPassword'] ?? false), 'pptpStored' => $type === 'pptp' && ($ppp['hasPassword'] ?? false),
			'administrator' => AdministratorAccount::name($doc),
			'url' => WebUiSettings::resolve($doc)->url(),
		]];
	}

	/** Everything the guide may change; a concurrent edit of any of it refuses the finish. */
	public function revision(DOMDocument $doc): string {
		$parts = [GeneralSettings::fromDocument($doc)->revision()];
		$path = new DOMXPath($doc);
		foreach (self::APPLIANCE_SECTIONS as $section) {
			foreach ($path->query('/freesense/' . $section) as $node) {
				$parts[] = $doc->saveXML($node);
			}
		}
		return hash('sha256', "freesense-setup-guide-v1\n" . implode("\n", $parts));
	}

	/**
	 * Validate and write the answers up to a step into this document.
	 * @param array<string,mixed> $answers
	 * @param array<string,array<string,mixed>> $devices
	 * @return array{changed:list<string>,url:?string,moves:bool,restart:bool,sections:list<string>}
	 */
	public function stage(DOMDocument $doc, array $answers, string $upTo, array $devices, WanAddress $wan): array {
		$level = array_search($upTo, self::STEPS, true);
		if ($level === false) {
			throw new InvalidArgumentException('Unknown Setup Guide step.');
		}
		$saved = $this->current($doc, $devices);
		$current = $saved['answers'];
		$mode = (string)($answers['mode'] ?? $current['mode']);
		if (!in_array($mode, self::MODES, true) || ($mode === 'router' && $saved['facts']['single'])) {
			throw new InvalidField('mode', 'This system has one interface. Assign a LAN under Interfaces > Assignments first.');
		}
		$before = self::management($doc);
		$differs = static fn(array $keys): bool => array_any($keys, static fn(string $key): bool => ($answers[$key] ?? $current[$key]) !== $current[$key]);
		$changed = [];
		if ($differs(self::GENERAL)) {
			$this->saveGeneral($doc, $answers + $current);
			$changed[] = 'general';
		}
		if ($mode === 'appliance') {
			$network = $level >= 2 && $this->stageAppliance($doc, $answers + $current, $saved['facts'], $differs(self::APPLIANCE), $devices, $wan);
			if ($network) {
				$changed[] = 'network';
			}
			if ($level >= 4 && $this->password($doc, $answers) !== null) {
				$changed[] = 'password';
			}
			// Interface changes of an appliance take effect at the next start.
			return ['changed' => $changed, 'url' => WebUiSettings::resolve($doc)->url(), 'moves' => self::management($doc) !== $before,
				'restart' => $network, 'sections' => self::APPLIANCE_SECTIONS];
		}
		$type = (string)($answers['wan_type'] ?? $current['wan_type']);
		if (!array_key_exists($type, self::WAN_BY_TYPE) || ($type === self::KEEP && $current['wan_type'] !== self::KEEP)) {
			throw new InvalidField('wan_type', 'Choose how the WAN gets its IPv4 address.');
		}
		$wanChanged = $level >= 2 && $saved['facts']['hasWan'] && $differs([...self::WAN_COMMON, ...self::WAN_BY_TYPE[$type]]);
		$lanChanged = $level >= 3 && $saved['facts']['hasLan'] && $differs(self::LAN);
		// The LAN first, so a static WAN is checked against the LAN network the guide will leave behind. While one of the two is
		// being saved, the address the other is about to give up is set aside.
		if ($lanChanged) {
			$this->without($doc, $wanChanged ? 'wan' : null, fn() => $this->saveLan($doc, $answers + $current, $devices, $wan));
			$changed[] = 'lan';
		}
		if ($wanChanged) {
			// A LAN that moves, or is still to be asked, gives its present network up.
			$uplink = $level === 2 || $lanChanged ? $wan->releasing([$saved['facts']['lanDevice']]) : $wan;
			$this->without($doc, $level === 2 ? 'lan' : null, fn() => $this->saveWan($doc, $answers + $current, $type, $devices, $uplink));
			$changed[] = 'wan';
		}
		if ($level >= 4 && $this->password($doc, $answers) !== null) {
			$changed[] = 'password';
		}
		$pppBefore = in_array($saved['facts']['wanType'], InterfaceSettings::LATER_TYPES, true);
		return ['changed' => $changed, 'url' => WebUiSettings::resolve($doc)->url(), 'moves' => self::management($doc) !== $before,
			// A changed LAN address and a PPP link (mpd5) take effect at the next start; everything else applies at once.
			'restart' => $lanChanged || ($wanChanged && ($pppBefore || in_array($type, InterfaceSettings::LATER_TYPES, true))),
			'sections' => self::ROUTER_SECTIONS];
	}

	/** What decides where the WebUI is: the management role, its port and its address. */
	private static function management(DOMDocument $doc): string {
		$role = ApplianceTopology::of($doc)->managementRole ?? 'lan';
		$path = new DOMXPath($doc);
		return implode(' ', [$role, ...array_map(static fn(string $name): string => trim((string)$path->evaluate("string(/freesense/interfaces/$role/$name)")),
			['if', 'ipaddr', 'subnet'])]);
	}

	/** The single interface as it is, or, on a router, the address the operator is likely using now: the LAN's. */
	private function appliance(bool $single, ?array $wan, ?array $lan): array {
		$from = !$single && ($lan['type'] ?? '') === 'static' ? $lan : $wan;
		$type = ($from['type'] ?? '') === 'static' ? 'static' : 'dhcp';
		[$address, $prefix] = array_pad(explode('/', (string)($from['cidr'] ?? ''), 2), 2, '');
		return ['appliance_device' => (string)($from['ppp']['port'] ?? $from['device'] ?? ''), 'appliance_type' => $type, 'appliance_ip' => $address,
			'appliance_subnet' => $prefix === '' ? '24' : $prefix, 'appliance_gateway' => $single ? (string)($wan['gateway'] ?? '') : ''];
	}

	/** True when the network changes. A router becomes an appliance through SingleInterface; an appliance keeps all else. */
	private function stageAppliance(DOMDocument $doc, array $answers, array $facts, bool $differs, array $devices, WanAddress $wan): bool {
		if ($facts['single'] && !$differs) {
			return false;
		}
		$device = (string)$answers['appliance_device'];
		if (!in_array($device, $facts['ports'], true) || !isset($devices[$device])) {
			throw new InvalidField('appliance_device', 'Choose a network port of this system.');
		}
		$type = (string)$answers['appliance_type'];
		$ip = trim((string)$answers['appliance_ip']);
		if ($type === 'static' && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			throw new InvalidField('appliance_ip', 'Enter the IPv4 address of this system.');
		}
		$address = $type === 'static' ? $ip . '/' . $answers['appliance_subnet'] : 'dhcp';
		$gateway = $type === 'static' ? trim((string)$answers['appliance_gateway']) : '';
		try {
			if ($facts['single']) {
				$wan->edit($doc, $device, $address, $gateway === '' ? null : $gateway);
			} else {
				SingleInterface::apply($doc, $device, $address, $gateway === '' ? null : $gateway);
			}
		} catch (DomainException $error) {
			throw new InvalidField('mode', $error->getMessage());
		} catch (InvalidField $error) {
			throw new InvalidField($error->field === 'device' ? 'appliance_device' : 'appliance_ip', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new InvalidField(str_contains($error->getMessage(), 'gateway') ? 'appliance_gateway' : 'appliance_ip', $error->getMessage());
		}
		return true;
	}

	/** The new administrator password, null to keep the present one. */
	public function password(DOMDocument $doc, array $answers): ?string {
		$password = (string)($answers['password'] ?? '');
		$confirm = (string)($answers['password_confirm'] ?? '');
		if ($password === '' && $confirm === '') {
			return null;
		}
		if ($password === '') {
			throw new InvalidField('password', 'Enter the new password, or leave both fields empty.');
		}
		$errors = $this->passwords->errors(AdministratorAccount::name($doc), $password);
		if ($errors !== []) {
			throw new InvalidField('password', implode(' ', $errors));
		}
		if ($password !== $confirm) {
			throw new InvalidField('password_confirm', 'The passwords do not match.');
		}
		return $password;
	}

	private function interface(DOMDocument $doc, string $role, array $devices): ?array {
		if ((new DOMXPath($doc))->query('/freesense/interfaces/' . $role)->length !== 1) {
			return null;
		}
		return $this->interfaces->read($doc, $role, $devices);
	}

	private function saveGeneral(DOMDocument $doc, array $answers): void {
		$before = GeneralSettings::fromDocument($doc);
		$stored = $before->record();
		$rows = $stored['dns_servers'];
		$servers = [];
		// Which answer each saved row came from, so a refusal lands on the right field.
		$from = [];
		foreach (['dns_primary', 'dns_secondary'] as $index => $field) {
			$address = trim((string)$answers[$field]);
			if ($address === '') {
				continue;
			}
			$old = $rows[$index] ?? null;
			// An unchanged server keeps its gateway and host name from General Setup.
			$servers[] = $old !== null && $old['address'] === $address ? $old : ['address' => $address, 'gateway' => 'none'];
			$from[] = $field;
		}
		// The guide asks for two servers; further ones from General Setup stay.
		array_push($servers, ...array_slice($rows, 2));
		$values = ['hostname' => (string)$answers['hostname'], 'domain' => (string)$answers['domain'], 'dns_servers' => $servers,
			'dns_allow_override' => $answers['dns_allow_override'], 'dns_resolution' => (string)$answers['dns_resolution'],
			'timezone' => (string)$answers['timezone'],
			'timeservers' => preg_split('/\s+/', trim((string)$answers['timeserver']), -1, PREG_SPLIT_NO_EMPTY) ?: []] + $stored;
		try {
			$this->general->edit($doc, $before->revision(), $values);
		} catch (InvalidField $error) {
			$field = $error->field;
			if ($field === 'dns_servers') {
				$field = preg_match('/DNS server ([0-9]+)/', $error->getMessage(), $match) === 1 ? ($from[(int)$match[1] - 1] ?? 'dns_primary') : 'dns_primary';
			}
			throw new InvalidField($field === 'timeservers' ? 'timeserver' : $field, $error->getMessage());
		}
	}

	/** The values the interface page would send for an unchanged interface. */
	private function unchanged(array $state, string $role): array {
		return ['revision' => $state['revision'], 'descr' => $state['description'] !== '' ? $state['description'] : strtoupper($role),
			'enable' => $state['enabled'], 'type' => $state['type'], 'cidr' => $state['cidr'], 'gateway' => $state['gateway'],
			'blockpriv' => $state['blockpriv'], 'blockbogons' => $state['blockbogons']] + $state['ipv6Settings'];
	}

	private function saveWan(DOMDocument $doc, array $answers, string $type, array $devices, WanAddress $wan): void {
		$state = $this->interfaces->read($doc, 'wan', $devices);
		$text = static fn(string $name): string => trim((string)$answers[$name]);
		$values = ['blockpriv' => $answers['wan_blockpriv'], 'blockbogons' => $answers['wan_blockbogons'], 'spoofmac' => $text('wan_mac'),
			'mtu' => $text('wan_mtu'), 'mss' => $text('wan_mss')] + $this->unchanged($state, 'wan');
		if ($type !== self::KEEP) {
			$values = ['type' => $type, 'cidr' => '', 'gateway' => ''] + $values;
		}
		if ($type === 'static') {
			if ($text('wan_ip') === '') {
				throw new InvalidField('wan_ip', 'Enter the WAN IPv4 address.');
			}
			$values = ['cidr' => $text('wan_ip') . '/' . $text('wan_subnet'), 'gateway' => $text('wan_gateway')] + $values;
		} elseif ($type === 'dhcp') {
			$values['dhcphostname'] = $text('wan_dhcphostname');
		} elseif ($type === 'pppoe') {
			$values['ppp'] = ['username' => $text('pppoe_username'), 'password' => (string)$answers['pppoe_password'],
				'provider' => $text('pppoe_service'), 'ondemand' => $answers['pppoe_ondemand'], 'idletimeout' => $text('pppoe_idle')];
		} elseif ($type === 'pptp') {
			$values['ppp'] = ['username' => $text('pptp_username'), 'password' => (string)$answers['pptp_password'],
				'localip' => $text('pptp_localip'), 'subnet' => $text('pptp_localip') === '' ? '' : $text('pptp_localsubnet'),
				'gateway' => $text('pptp_remoteip'), 'ondemand' => $answers['pptp_ondemand'], 'idletimeout' => $text('pptp_idle')];
		}
		try {
			$this->interfaces->save($doc, 'wan', $values, $devices, $wan);
		} catch (InvalidField $error) {
			throw new InvalidField(self::wanField($error, $type), $error->getMessage());
		}
	}

	private static function wanField(InvalidField $error, string $type): string {
		if ($error->field === 'ppp') {
			$message = strtolower($error->getMessage());
			$word = match (true) {
				str_contains($message, 'password') => 'password',
				str_contains($message, 'idle') => 'idle',
				str_contains($message, 'service') => 'service',
				str_contains($message, 'local ip'), str_contains($message, 'subnet') => 'localip',
				str_contains($message, 'gateway') => 'remoteip',
				str_contains($message, 'username') => 'username',
				default => '',
			};
			$field = $type . '_' . $word;
			return in_array($field, self::WAN_BY_TYPE[$type] ?? [], true) ? $field : 'wan_type';
		}
		return match ($error->field) {
			'cidr' => 'wan_ip', 'gateway' => 'wan_gateway', 'spoofmac' => 'wan_mac', 'mtu' => 'wan_mtu', 'mss' => 'wan_mss',
			'dhcphostname' => 'wan_dhcphostname', 'blockpriv' => 'wan_blockpriv', 'blockbogons' => 'wan_blockbogons',
			default => 'wan_type',
		};
	}

	private function saveLan(DOMDocument $doc, array $answers, array $devices, WanAddress $wan): void {
		$type = (string)$answers['lan_type'];
		if (!in_array($type, ['static', 'dhcp'], true)) {
			throw new InvalidField('lan_type', 'Choose how the LAN gets its IPv4 address.');
		}
		$address = trim((string)$answers['lan_ip']);
		$prefix = trim((string)$answers['lan_subnet']);
		if ($type === 'static' && filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			throw new InvalidField('lan_ip', 'Enter the IPv4 address of the firewall on the LAN.');
		}
		if ($type === 'static' && (!ctype_digit($prefix) || (int)$prefix < 1 || (int)$prefix > 31)) {
			throw new InvalidField('lan_subnet', 'Invalid subnet mask, choose a mask less than 32.');
		}
		$web = WebUiSettings::resolve($doc);
		$state = $this->interfaces->read($doc, 'lan', $devices);
		try {
			$this->interfaces->save($doc, 'lan', ['type' => $type, 'cidr' => $type === 'static' ? "$address/$prefix" : '', 'gateway' => '']
				+ $this->unchanged($state, 'lan'), $devices, $wan);
		} catch (InvalidField $error) {
			throw new InvalidField($type === 'static' ? 'lan_ip' : 'lan_type', $error->getMessage());
		}
		if ($web->wanted() && WebUiSettings::prerequisites($doc, $web->port) === WebUiState::LanUnassigned) {
			throw new InvalidField('lan_ip', 'The WebUI needs a static IPv4 address on the LAN.');
		}
		// A DHCP server stays saved on a DHCP LAN and simply does not run: it needs a static address.
		if ($type === 'static' && (LanDhcpRange::follow($doc, $address, (int)$prefix) !== null
			|| (new DOMXPath($doc))->query('/freesense/dhcpd/lan/enable')->length > 0)) {
			try {
				ServerConfig::fromSaved($doc);
			} catch (InvalidField $error) {
				throw new InvalidField('lan_ip', 'The LAN DHCP server does not fit this network: ' . $error->getMessage()
					. ' Adjust it on Services > DHCP Server first.');
			}
		}
	}

	/** Run a save while the named interface does not claim its saved IPv4 network. */
	private function without(DOMDocument $doc, ?string $role, callable $save): void {
		$find = static fn(): ?DOMElement => $role === null ? null : (new DOMXPath($doc))->query("/freesense/interfaces/$role/ipaddr")->item(0);
		$address = $find();
		$literal = $address !== null && filter_var($address->textContent, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
		$value = $literal ? $address->textContent : null;
		if ($literal) {
			$address->textContent = 'none';
		}
		try {
			$save();
		} finally {
			// The save may have replaced elements: find the field again.
			if ($literal && ($now = $find()) !== null && $now->textContent === 'none') {
				$now->textContent = $value;
			}
		}
	}
}
