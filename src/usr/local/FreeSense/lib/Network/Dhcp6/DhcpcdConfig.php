<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Dhcp6;

/**
 * Turn the stored 1.2 DHCPv6 and SLAAC client settings into one dhcpcd.conf for a manager-mode dhcpcd (1.2 wrote a dhcp6c.conf).
 * Pure: no file, process or clock. Every stored value is checked before it reaches the file; a value dhcpcd cannot express, or
 * one that is not valid, is left out of the file and listed by notes() with its reason, so the page shows it as saved only.
 * The mapping table is in planning/dhcpv6-client.md.
 */
final readonly class DhcpcdConfig {
	public const string HOOK = '/usr/local/libexec/freesense-dhcp6-hook';
	/** dhcp6c request option names and their dhcpcd DHCPv6 option names. */
	public const array REQUEST_OPTIONS = [
		'domain-name-servers' => 'dhcp6_name_servers', 'domain-name' => 'dhcp6_domain_search', 'ntp-servers' => 'dhcp6_ntp_server',
		'sip-server-address' => 'dhcp6_sip_servers_addresses', 'sip-server-domain-name' => 'dhcp6_sip_servers_names',
		'nis-server-address' => 'dhcp6_nis_servers', 'nis-domain-name' => 'dhcp6_nis_domain_name',
		'nisp-server-address' => 'dhcp6_nisp_servers', 'nisp-domain-name' => 'dhcp6_nisp_domain_name',
		'bcmcs-server-address' => 'dhcp6_bcms_server_a', 'bcmcs-server-domain-name' => 'dhcp6_bcms_server_d',
		'refreshtime' => 'dhcp6_info_refresh_time',
	];
	/** What the basic configuration asks for, as 1.2 did (`request domain-name-servers; request domain-name;`). */
	private const string BASIC_OPTIONS = 'dhcp6_name_servers, dhcp6_domain_search';

	/** @param list<Dhcp6ClientSettings> $clients */
	/** @param string $defaultGateway6 the saved IPv6 default gateway choice (System > Routing), '' for Automatic */
	public function __construct(private array $clients, private ?string $duid = null, private bool $debug = false,
		private string $hook = self::HOOK, private string $defaultGateway6 = '') {}

	/**
	 * Whether dhcpcd installs the default route learned on this interface. As in 1.2 only the default gateway routes: with
	 * Automatic that is the WAN's dynamic gateway, otherwise the chosen one (DefaultGatewayRoute installs any other choice).
	 */
	public function routes(Dhcp6ClientSettings $client): bool {
		$name = strtoupper($client->role) . ($client->mode === 'slaac' ? '_SLAAC' : '_DHCP6');
		return $this->defaultGateway6 === '' ? $client->role === 'wan' : $this->defaultGateway6 === $name;
	}

	/** True when there is at least one interface for the client to run on. */
	public function active(): bool {
		return $this->clients !== [];
	}

	/** @return list<string> every interface the manager must handle: the clients and the interfaces they delegate to */
	public function devices(): array {
		$devices = [];
		foreach ($this->clients as $client) {
			$devices[$client->device] = true;
			foreach ($this->delegates($client) as $target) {
				$devices[$target['device']] = true;
			}
		}
		return array_keys($devices);
	}

	public function render(): string {
		$lines = ['# FreeSense DHCPv6 and SLAAC client. Generated from the interface settings; changes here are replaced.',
			'script ' . $this->hook, 'ipv6only', 'noipv6rs', 'slaac hwaddr', 'noup'];
		$lines[] = $this->duid === null ? 'duid' : 'duid ' . self::duidText($this->duid);
		if ($this->debug) {
			$lines[] = 'debug';
		}
		$devices = $this->devices();
		$lines[] = 'allowinterfaces ' . ($devices === [] ? '-' : implode(' ', $devices));
		$clientDevices = [];
		foreach ($this->clients as $client) {
			$clientDevices[$client->device] = true;
			$lines[] = '';
			$lines[] = 'interface ' . $client->device;
			array_push($lines, ...array_map(static fn(string $line): string => "\t" . $line, $this->interfaceLines($client)[0]));
			if (!$this->routes($client)) {
				$lines[] = "\tnogateway";
			}
		}
		foreach ($devices as $device) {
			if (!isset($clientDevices[$device])) {
				// A delegation target: dhcpcd must manage it to assign the prefix, but it asks for nothing there itself.
				array_push($lines, '', 'interface ' . $device, "\tnodhcp6");
			}
		}
		return implode("\n", $lines) . "\n";
	}

	/** @return list<array{role:string,field:string,reason:string}> stored settings that are saved but not in the file */
	public function notes(): array {
		$notes = [];
		foreach ($this->clients as $client) {
			foreach ($this->interfaceLines($client)[1] as [$field, $reason]) {
				$notes[] = ['role' => $client->role, 'field' => $field, 'reason' => $reason];
			}
		}
		return $notes;
	}

	/** The DUID as dhcpcd writes it: colon-separated octets without the two-octet length dhcp6c kept in front. */
	public static function duidText(string $stored): string {
		$octets = explode(':', $stored);
		return implode(':', array_slice($octets, 2));
	}

	/** @return array{0:list<string>,1:list<array{0:string,1:string}>} the interface block and the notes for this client */
	private function interfaceLines(Dhcp6ClientSettings $client): array {
		$notes = self::commonNotes($client);
		if ($client->mode === 'slaac') {
			// 1.2 let the kernel do SLAAC and ran dhcp6c information-only for the name servers; dhcpcd does both.
			return [['ipv6rs', 'inform6', 'option ' . self::BASIC_OPTIONS], $notes];
		}
		if ($client->flag('adv_dhcp6_config_advanced') && !$client->flag('adv_dhcp6_config_file_override')) {
			[$lines, $more] = $this->advancedLines($client);
			return [$lines, [...$notes, ...$more]];
		}
		$lines = ['ipv6rs'];
		if (!$client->flag('dhcp6prefixonly')) {
			$lines[] = 'ia_na ' . $client->iaid;
		}
		if ($client->pdLength !== null) {
			$hint = $client->flag('dhcp6-ia-pd-send-hint') ? '/::/' . $client->delegatedLength() : '';
			$lines[] = 'ia_pd ' . $client->iaid . $hint . ' ' . self::targets($this->delegates($client));
		} elseif ($client->trackers !== []) {
			$notes[] = ['dhcp6-ia-pd-len', 'No prefix delegation size is set, so the interfaces that track this one get no prefix.'];
		}
		$lines[] = 'option ' . self::BASIC_OPTIONS;
		return [$lines, $notes];
	}

	/** @return list<array{0:string,1:string}> notes that apply in every mode */
	private static function commonNotes(Dhcp6ClientSettings $client): array {
		$notes = [];
		if ($client->mode === 'dhcp6') {
			if ($client->flag('adv_dhcp6_config_file_override')) {
				$notes[] = ['adv_dhcp6_config_file_override', 'Saved. The file is in dhcp6c syntax, which dhcpcd cannot read; the client runs from the fields on this page.'];
			}
			if (!$client->flag('dhcp6withoutra')) {
				$notes[] = ['dhcp6withoutra', 'dhcpcd starts DHCPv6 at once when it asks for an address or a prefix, so it does not wait for a RA either way.'];
			}
		}
		// "Use IPv4 connectivity as parent interface" picks the client device (Dhcp6ClientSettings via PppLink::ipv6Device): no note.
		return $notes;
	}

	/** @return array{0:list<string>,1:list<array{0:string,1:string}>} */
	private function advancedLines(Dhcp6ClientSettings $client): array {
		$adv = $client->advanced;
		$notes = [];
		$lines = ['ipv6rs'];
		$options = [];
		$requests = [];
		$assoc = ['na' => [], 'pd' => []];
		foreach (self::split($adv['adv_dhcp6_interface_statement_send_options']) as $option) {
			if (preg_match('/\Aia-(na|pd)(?:\h+([0-9]{1,10}))?\z/D', $option, $match) === 1) {
				$assoc[$match[1]][] = (int)($match[2] ?? 0);
			} elseif ($option === 'rapid-commit') {
				$options[] = 'rapid_commit';
			} elseif (preg_match('/\Aauthentication\h+[A-Za-z0-9_.-]{1,64}\z/D', $option) === 1) {
				continue; // dhcpcd authenticates from authprotocol and authtoken below.
			} else {
				$notes[] = ['adv_dhcp6_interface_statement_send_options', 'dhcpcd cannot send "' . self::shown($option) . '"; it is saved only.'];
			}
		}
		foreach (self::split($adv['adv_dhcp6_interface_statement_request_options']) as $option) {
			if (isset(self::REQUEST_OPTIONS[$option])) {
				$requests[] = self::REQUEST_OPTIONS[$option];
			} else {
				$notes[] = ['adv_dhcp6_interface_statement_request_options', 'dhcpcd has no option "' . self::shown($option) . '"; it is saved only.'];
			}
		}
		if ($adv['adv_dhcp6_interface_statement_script'] !== '') {
			$notes[] = ['adv_dhcp6_interface_statement_script', 'Saved. dhcpcd runs the FreeSense hook; a dhcp6c script would see different variables, so it is not run.'];
		}
		$informOnly = $adv['adv_dhcp6_interface_statement_information_only_enable'] !== '';
		if ($informOnly) {
			$lines[] = 'inform6';
		}
		$address = $this->advancedAddress($adv, $notes);
		$prefix = $this->advancedPrefix($adv, $notes);
		$targets = $this->advancedTargets($client, $adv, $prefix, $notes);
		if (!$informOnly) {
			foreach (array_values(array_unique($assoc['na'])) as $id) {
				$lines[] = 'ia_na ' . $id . ($address !== null && $address[0] === $id ? '/' . $address[1] : '');
			}
			foreach (array_values(array_unique($assoc['pd'])) as $id) {
				$hint = $prefix !== null && $prefix[0] === $id ? '/' . $prefix[1] . '/' . $prefix[2] : '';
				$lines[] = 'ia_pd ' . $id . $hint . ' ' . self::targets($targets);
			}
		} elseif ($assoc['na'] !== [] || $assoc['pd'] !== []) {
			$notes[] = ['adv_dhcp6_interface_statement_information_only_enable', 'Information only is on, so the address and prefix requests are not sent.'];
		}
		if ($adv['adv_dhcp6_id_assoc_statement_address_enable'] !== '' && $assoc['na'] === []) {
			$notes[] = ['adv_dhcp6_id_assoc_statement_address_enable', 'As in 1.2, an address is asked for only when the send options name "ia-na".'];
		}
		if ($adv['adv_dhcp6_id_assoc_statement_prefix_enable'] !== '' && $assoc['pd'] === []) {
			$notes[] = ['adv_dhcp6_id_assoc_statement_prefix_enable', 'As in 1.2, a prefix is asked for only when the send options name "ia-pd".'];
		}
		$requested = array_values(array_unique([...$options, ...$requests]));
		if ($requested !== []) {
			$lines[] = 'option ' . implode(', ', $requested);
		}
		array_push($lines, ...$this->authentication($adv, $notes));
		return [$lines, $notes];
	}

	/** @return ?array{0:int,1:string} the na IAID and its address hint */
	private function advancedAddress(array $adv, array &$notes): ?array {
		if ($adv['adv_dhcp6_id_assoc_statement_address_enable'] === '') {
			return null;
		}
		$id = self::iaid($adv['adv_dhcp6_id_assoc_statement_address_id']);
		foreach (['pltime', 'vltime'] as $time) {
			if ($adv['adv_dhcp6_id_assoc_statement_address_' . $time] !== '') {
				$notes[] = ['adv_dhcp6_id_assoc_statement_address_' . $time, 'Saved. dhcpcd cannot ask for an address lifetime.'];
			}
		}
		$address = $adv['adv_dhcp6_id_assoc_statement_address'];
		if ($address === '') {
			return null;
		}
		if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
			$notes[] = ['adv_dhcp6_id_assoc_statement_address', 'Not a valid IPv6 address; it is saved but not sent.'];
			return null;
		}
		return [$id, inet_ntop(inet_pton($address))];
	}

	/** @return ?array{0:int,1:string,2:int} the pd IAID, its prefix hint and its length */
	private function advancedPrefix(array $adv, array &$notes): ?array {
		if ($adv['adv_dhcp6_id_assoc_statement_prefix_enable'] === '') {
			return null;
		}
		$id = self::iaid($adv['adv_dhcp6_id_assoc_statement_prefix_id']);
		foreach (['pltime', 'vltime'] as $time) {
			if ($adv['adv_dhcp6_id_assoc_statement_prefix_' . $time] !== '') {
				$notes[] = ['adv_dhcp6_id_assoc_statement_prefix_' . $time, 'Saved. dhcpcd cannot ask for a prefix lifetime.'];
			}
		}
		$prefix = $adv['adv_dhcp6_id_assoc_statement_prefix'];
		if ($prefix === '') {
			return null;
		}
		$parts = explode('/', $prefix, 2);
		if (count($parts) !== 2 || filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false
			|| preg_match('/\A(?:[1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])\z/D', $parts[1]) !== 1) {
			$notes[] = ['adv_dhcp6_id_assoc_statement_prefix', 'dhcpcd needs the prefix hint with its length, such as ::/56; it is saved but not sent.'];
			return null;
		}
		return [$id, inet_ntop(inet_pton($parts[0])), (int)$parts[1]];
	}

	/** @return list<array{device:string,prefixId:int,length:int}> */
	private function advancedTargets(Dhcp6ClientSettings $client, array $adv, ?array $prefix, array &$notes): array {
		$sla = $adv['adv_dhcp6_prefix_interface_statement_sla_id'];
		$role = $adv['adv_dhcp6_prefix_selected_interface'];
		if ($sla === '') {
			// 1.2 assigned no prefix in advanced mode without a prefix interface statement; tracking interfaces still get theirs here.
			return $this->delegates($client);
		}
		$device = $this->deviceOf($client, $role);
		if (preg_match('/\A[0-9]{1,10}\z/D', $sla) !== 1 || $device === null) {
			$notes[] = ['adv_dhcp6_prefix_interface_statement_sla_id', 'The prefix interface or sla-id is not valid; no prefix is assigned from it.'];
			return $this->delegates($client);
		}
		$length = 64;
		$slaLength = $adv['adv_dhcp6_prefix_interface_statement_sla_len'];
		if ($slaLength !== '') {
			$base = $prefix[2] ?? $client->delegatedLength();
			if (preg_match('/\A[0-9]{1,3}\z/D', $slaLength) === 1 && $base !== null && $base + (int)$slaLength <= 128) {
				$length = $base + (int)$slaLength;
			} else {
				$notes[] = ['adv_dhcp6_prefix_interface_statement_sla_len', 'Saved. dhcpcd derives the sla length; the prefix interface gets a /64.'];
			}
		}
		return [['device' => $device, 'prefixId' => (int)$sla, 'length' => $length]];
	}

	/** The device of the role named by the advanced prefix interface, looked up among this client's trackers or the client itself. */
	private function deviceOf(Dhcp6ClientSettings $client, string $role): ?string {
		foreach ($client->trackers as $tracker) {
			if ($tracker['role'] === $role) {
				return $tracker['device'];
			}
		}
		return null;
	}

	/** @return list<string> authprotocol and authtoken lines for 1.2 delayed authentication */
	private function authentication(array $adv, array &$notes): array {
		$lines = [];
		$name = $adv['adv_dhcp6_authentication_statement_authname'];
		$protocol = $adv['adv_dhcp6_authentication_statement_protocol'];
		if ($name === '' && $protocol === '' && $adv['adv_dhcp6_key_info_statement_keyname'] === '') {
			return [];
		}
		if ($name === '' || $protocol !== 'delayed') {
			$notes[] = ['adv_dhcp6_authentication_statement_protocol', 'As in 1.2, only the delayed protocol with an authname is used; it is saved only.'];
			return [];
		}
		$algorithm = strtolower(str_replace('-', '', $adv['adv_dhcp6_authentication_statement_algorithm']));
		if ($algorithm !== '' && $algorithm !== 'hmacmd5') {
			$notes[] = ['adv_dhcp6_authentication_statement_algorithm', 'dhcpcd supports only HMAC-MD5; the authentication is saved only.'];
			return [];
		}
		$rdm = $adv['adv_dhcp6_authentication_statement_rdm'];
		if ($rdm !== '' && $rdm !== 'monocounter') {
			$notes[] = ['adv_dhcp6_authentication_statement_rdm', 'dhcpcd supports only the monocounter RDM; the authentication is saved only.'];
			return [];
		}
		$lines[] = 'authprotocol delayed hmac-md5 monocounter';
		$realm = $adv['adv_dhcp6_key_info_statement_realm'];
		$keyId = $adv['adv_dhcp6_key_info_statement_keyid'];
		$secret = base64_decode($adv['adv_dhcp6_key_info_statement_secret'], true);
		$expire = $adv['adv_dhcp6_key_info_statement_expire'];
		$expire = $expire === '' ? 'forever' : $expire;
		if ($adv['adv_dhcp6_key_info_statement_keyname'] === '' || preg_match('/\A[\x21\x23-\x5b\x5d-\x7e ]{1,128}\z/D', $realm) !== 1
			|| preg_match('/\A[0-9]{1,10}\z/D', $keyId) !== 1 || $secret === false || $secret === ''
			|| preg_match('/\A(?:forever|(?:[0-9]{4}-[0-9]{2}-[0-9]{2} )?[0-9]{2}:[0-9]{2})\z/D', $expire) !== 1) {
			$notes[] = ['adv_dhcp6_key_info_statement_keyname', 'The key information is incomplete or not valid, so no authentication key is configured.'];
			return $lines;
		}
		$lines[] = 'authtoken ' . $keyId . ' "' . $realm . '" ' . ($expire === 'forever' ? 'forever' : '"' . $expire . '"') . ' 0x' . bin2hex($secret);
		return $lines;
	}

	/** @return list<array{device:string,prefixId:int,length:int}> the tracking interfaces, each with its prefix ID and a /64 */
	private function delegates(Dhcp6ClientSettings $client): array {
		if ($client->mode !== 'dhcp6') {
			return [];
		}
		$room = $client->pdLength === null ? 0 : (1 << $client->pdLength) - 1;
		$targets = [];
		foreach ($client->trackers as $tracker) {
			// 1.2 limits the prefix ID to the room the delegation size leaves (2^sla-len - 1).
			if ($client->pdLength !== null && $tracker['prefixId'] <= $room) {
				$targets[] = ['device' => $tracker['device'], 'prefixId' => $tracker['prefixId'], 'length' => 64];
			}
		}
		return $targets;
	}

	/** @param list<array{device:string,prefixId:int,length:int}> $targets */
	private static function targets(array $targets): string {
		if ($targets === []) {
			return '-';
		}
		// Suffix 0: the router address comes from the interface identifier (EUI-64 under "slaac hwaddr"), as dhcp6c assigned it.
		return implode(' ', array_map(static fn(array $t): string => $t['device'] . '/' . $t['prefixId'] . '/' . $t['length'] . '/0', $targets));
	}

	private static function iaid(string $text): int {
		return preg_match('/\A[0-9]{1,9}\z/D', $text) === 1 ? (int)$text : 0;
	}

	/** @return list<string> the comma-separated dhcp6c option list, trimmed, without empty items */
	private static function split(string $text): array {
		return array_values(array_filter(array_map(static fn(string $part): string => trim(preg_replace('/\s+/', ' ', $part)), explode(',', $text)),
			static fn(string $part): bool => $part !== ''));
	}

	private static function shown(string $text): string {
		$text = preg_replace('/[^\x20-\x7e]/', '?', $text);
		return strlen($text) > 48 ? substr($text, 0, 45) . '...' : $text;
	}
}
