<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * Interfaces > PPPs: the `ppps/ppp` records of the pinned configuration (interfaces_ppps_edit.php). The element names,
 * base64 secrets, comma-separated per-link lists and "flag present means on" switches stay as 1.2 stores them. A record is
 * addressed by its `ptpid`; its device is `<type><ptpid>` (pppoe0), which the interface that uses it names in `if`.
 * The PPPoE periodic reset keeps its pinned `cron/item` entry (command /var/etc/pppoe_restart_<device>).
 */
final readonly class PppLinks {
	public const array TYPES = ['ppp', 'pppoe', 'pptp', 'l2tp'];
	public const array TYPE_LABELS = ['ppp' => 'PPP', 'pppoe' => 'PPPoE', 'pptp' => 'PPTP', 'l2tp' => 'L2TP'];
	public const array PRESETS = ['monthly' => ['0', '0', '1', '*', '*'], 'weekly' => ['0', '0', '*', '*', '0'],
		'daily' => ['0', '0', '*', '*', '*'], 'hourly' => ['0', '*', '*', '*', '*']];
	public const int MAX = 64;
	public const int MAX_LINKS = 8;
	/** Switches whose stored presence disables an mpd feature (the pinned "Disable ..." checkboxes), plus the two others. */
	public const array FLAGS = ['vjcomp', 'tcpmssfix', 'shortseq', 'acfcomp', 'protocomp', 'pppoe-multilink-over-singlelink', 'mtu-override'];
	public const array LINK_FIELDS = ['localip', 'subnet', 'gateway', 'bandwidth', 'mtu', 'mru', 'mrru'];
	private const string MODEM_PORT = '~\A/dev/(?:cua[A-Za-z0-9.]{1,16}|modem[0-9]{0,3})\z~';

	/** @return list<array<string,mixed>> */
	public static function all(DOMDocument $doc): array {
		$rows = [];
		foreach (self::elements($doc) as $element) {
			$rows[] = self::record($doc, $element);
		}
		return $rows;
	}

	public static function revision(DOMDocument $doc): string {
		$parts = [];
		foreach (self::elements($doc) as $element) {
			$parts[] = $element->C14N();
		}
		$cron = [];
		foreach ((new DOMXPath($doc))->query('/freesense/cron/item[contains(command, "/pppoe_restart_")]') as $item) {
			$cron[] = $item->C14N();
		}
		return hash('sha256', json_encode([$parts, $cron], JSON_THROW_ON_ERROR));
	}

	public static function draft(DOMDocument $doc): array {
		return ['revision' => self::revision($doc), 'rows' => self::all($doc)];
	}

	public static function find(DOMDocument $doc, string $id): ?array {
		$element = self::element($doc, $id);
		return $element === null ? null : self::record($doc, $element);
	}

	/** The stored record of a device (pppoe0), with secrets decoded, for the configuration writer only. */
	public static function forDevice(DOMDocument $doc, string $device): ?array {
		foreach (self::elements($doc) as $element) {
			if (self::text($element, 'if') === $device) {
				return self::stored($element);
			}
		}
		return null;
	}

	/** The interface role that names this device in `if`, or null. */
	public static function role(DOMDocument $doc, string $device): ?string {
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*') as $interface) {
			if ($interface instanceof DOMElement && self::text($interface, 'if') === $device) {
				return $interface->tagName;
			}
		}
		return null;
	}

	/**
	 * Create (id null) or replace one record. Absent or empty password/secret keep the stored value.
	 * @return array{revision:string,id:string}
	 */
	public static function save(DOMDocument $doc, string $revision, ?string $id, array $values): array {
		if (!hash_equals(self::revision($doc), $revision)) {
			throw new DomainException('The PPP settings changed. Refresh before saving.');
		}
		$current = $id === null ? null : self::element($doc, $id);
		if ($id !== null && $current === null) {
			throw new InvalidField('id', 'The selected PPP is unavailable.');
		}
		if ($current === null && count(self::elements($doc)) >= self::MAX) {
			throw new InvalidField('type', 'At most ' . self::MAX . ' PPP links can be configured.');
		}
		$type = $values['type'] ?? '';
		if (!in_array($type, self::TYPES, true)) {
			throw new InvalidField('type', 'Please choose a Link Type.');
		}
		$stored = $current === null ? [] : self::stored($current);
		$ptpid = $current === null ? self::nextId($doc) : self::text($current, 'ptpid');
		$device = $type . $ptpid;
		$oldDevice = $current === null ? null : self::text($current, 'if');
		if ($oldDevice !== null && $oldDevice !== $device && self::role($doc, $oldDevice) !== null) {
			throw new InvalidField('type', 'The link type cannot change while an interface uses this PPP.');
		}
		$links = self::links($type, $values['links'] ?? []);
		self::requireCarpPorts($doc, $links);
		$username = (string)($values['username'] ?? '');
		$password = (string)($values['password'] ?? '');
		$keepPassword = $password === '' && isset($stored['password']);
		if ($type !== 'ppp') {
			if ($username === '') {
				throw new InvalidField('username', 'Enter the Username.');
			}
			if ($password === '' && !$keepPassword) {
				throw new InvalidField('password', 'Enter the Password.');
			}
		}
		self::line('username', $username, 128);
		self::line('password', $password, 128);
		$secret = (string)($values['secret'] ?? '');
		self::line('secret', $secret, 128);
		$descr = (string)($values['descr'] ?? '');
		self::line('descr', $descr, 128);
		$ondemand = ($values['ondemand'] ?? false) === true;
		$idle = (string)($values['idletimeout'] ?? '');
		if ($idle !== '' && !TextFormat::DigitsOrEmpty->accepts($idle)) {
			throw new InvalidField('idletimeout', 'The idle timeout value must be an integer.');
		}
		if ($ondemand && $idle === '' && $type !== 'ppp') {
			throw new InvalidField('idletimeout', 'Enter the Idle timeout value for Dial on demand.');
		}
		foreach (['provider', 'providerplan'] as $name) {
			if (preg_match('/[\x00-\x1F\x7F<>"\\\\]/', (string)($values[$name] ?? '')) === 1) {
				throw new InvalidField($name, 'The Service provider, Plan and Service name fields contain invalid characters.');
			}
		}
		$provider = (string)($values['provider'] ?? '');
		self::line('provider', $provider, 128);
		$nullService = ($values['nullService'] ?? false) === true;
		if ($type === 'pppoe' && $provider !== '' && $nullService) {
			throw new InvalidField('nullService', 'Do not specify both a Service name and a NULL Service name.');
		}
		$hostuniq = (string)($values['hostuniq'] ?? '');
		if ($hostuniq !== '' && preg_match('/\A(?:0x[0-9a-fA-F]{1,62}|[A-Za-z0-9]{1,64})\z/', $hostuniq) !== 1) {
			throw new InvalidField('hostuniq', 'The Host-Uniq value can only be hexadecimal or letters and numbers.');
		}
		$reset = $type === 'pppoe' ? self::reset($values) : null;
		$modem = $type === 'ppp' ? self::modem($values) : [];

		$element = $current ?? self::container($doc)->appendChild($doc->createElement('ppp'));
		$put = static fn(string $name, ?string $value) => InterfaceAssignments::put($element, $name, $value);
		$flag = static fn(string $name, bool $on) => $put($name, $on ? '' : null);
		$put('ptpid', $ptpid);
		$put('type', $type);
		$put('if', $device);
		$put('ports', implode(',', array_column($links, 'port')));
		$put('username', $username);
		$put('password', $keepPassword ? base64_encode((string)$stored['password']) : base64_encode($password));
		// The L2TP shared secret is optional: a new value replaces it, an empty field keeps it unless "clear" was chosen.
		$keptSecret = ($values['clearSecret'] ?? false) !== true && ($stored['secret'] ?? '') !== '' ? $stored['secret'] : null;
		$put('secret', $type !== 'l2tp' ? null : ($secret !== '' ? base64_encode($secret) : ($keptSecret === null ? null : base64_encode($keptSecret))));
		$flag('ondemand', $ondemand);
		$put('idletimeout', $idle !== '' ? $idle : null);
		$flag('uptime', ($values['uptime'] ?? false) === true);
		$put('descr', $descr !== '' ? $descr : null);
		foreach (['country', 'providerplan', 'initstr', 'simpin', 'pin-wait', 'apn', 'apnum', 'phone', 'connect-timeout',
			'pppoe-reset-type', 'hostuniq', 'localip', 'subnet', 'gateway'] as $name) {
			$put($name, null);
		}
		if ($type === 'ppp') {
			$put('provider', $provider !== '' ? $provider : null);
			foreach ($modem as $name => $value) {
				$put($name, $value);
			}
		} elseif ($type === 'pppoe') {
			// The pinned editor stores an empty element for "Configure NULL service name" and drops it otherwise.
			$put('provider', $provider !== '' ? $provider : ($nullService ? '' : null));
			$put('hostuniq', $hostuniq !== '' ? strtolower($hostuniq) : null);
			$put('pppoe-reset-type', $reset['type'] ?? null);
		} else {
			$put('provider', null);
			foreach (['localip', 'subnet', 'gateway'] as $name) {
				$put($name, implode(',', array_column($links, $name)));
			}
		}
		foreach (self::FLAGS as $name) {
			$flag($name, ($values[self::camel($name)] ?? false) === true);
		}
		foreach (['bandwidth', 'mtu', 'mru', 'mrru'] as $name) {
			$list = array_column($links, $name);
			$put($name, array_filter($list, static fn(string $value): bool => $value !== '') === [] ? null : implode(',', $list));
		}
		self::writeReset($doc, $oldDevice, $device, $reset);
		return ['revision' => self::revision($doc), 'id' => $ptpid];
	}

	public static function remove(DOMDocument $doc, string $revision, string $id): array {
		if (!hash_equals(self::revision($doc), $revision)) {
			throw new DomainException('The PPP settings changed. Refresh before deleting.');
		}
		$element = self::element($doc, $id) ?? throw new InvalidField('id', 'The selected PPP is unavailable.');
		$device = self::text($element, 'if');
		if ($device !== null && self::role($doc, $device) !== null) {
			throw new InvalidField('id', 'This point-to-point link cannot be deleted because it is still being used as an interface.');
		}
		self::writeReset($doc, $device, $device ?? '', null);
		$element->parentNode->removeChild($element);
		return ['revision' => self::revision($doc)];
	}

	/** The stored record with decoded secrets and lists; used by the writer and the interface page. */
	public static function stored(DOMElement $element): array {
		$values = [];
		foreach ($element->childNodes as $child) {
			if ($child instanceof DOMElement) {
				$values[$child->tagName] = $child->textContent;
			}
		}
		foreach (['password', 'secret', 'initstr'] as $name) {
			if (isset($values[$name])) {
				$decoded = base64_decode($values[$name], true);
				$values[$name] = $decoded === false ? '' : $decoded;
			}
		}
		return $values;
	}

	private static function record(DOMDocument $doc, DOMElement $element): array {
		$stored = self::stored($element);
		$type = $stored['type'] ?? '';
		$ports = array_values(array_filter(explode(',', $stored['ports'] ?? ''), static fn(string $port): bool => $port !== ''));
		$lists = [];
		foreach (self::LINK_FIELDS as $name) {
			$lists[$name] = explode(',', $stored[$name] ?? '');
		}
		$links = [];
		foreach ($ports as $index => $port) {
			$link = ['port' => $port];
			foreach (self::LINK_FIELDS as $name) {
				$link[$name] = trim($lists[$name][$index] ?? '');
			}
			$links[] = $link;
		}
		$reset = self::readReset($doc, $stored['if'] ?? '', $stored['pppoe-reset-type'] ?? '');
		$row = ['id' => $stored['ptpid'] ?? '', 'type' => $type, 'typeLabel' => self::TYPE_LABELS[$type] ?? $type,
			'device' => $stored['if'] ?? '', 'ports' => $ports, 'links' => $links, 'descr' => $stored['descr'] ?? '',
			'username' => $stored['username'] ?? '', 'hasPassword' => ($stored['password'] ?? '') !== '',
			'hasSecret' => ($stored['secret'] ?? '') !== '', 'ondemand' => isset($stored['ondemand']),
			'idletimeout' => $stored['idletimeout'] ?? '', 'uptime' => isset($stored['uptime']),
			'provider' => $type === 'ppp' || $type === 'pppoe' ? ($stored['provider'] ?? '') : '',
			'nullService' => $type === 'pppoe' && array_key_exists('provider', $stored) && $stored['provider'] === '',
			'hostuniq' => $stored['hostuniq'] ?? '', 'country' => $stored['country'] ?? '', 'providerplan' => $stored['providerplan'] ?? '',
			'phone' => $stored['phone'] ?? '', 'apn' => $stored['apn'] ?? '', 'apnum' => $stored['apnum'] ?? '',
			'simpin' => $stored['simpin'] ?? '', 'pinWait' => $stored['pin-wait'] ?? '', 'initstr' => $stored['initstr'] ?? '',
			'connectTimeout' => $stored['connect-timeout'] ?? ''] + $reset;
		foreach (self::FLAGS as $name) {
			$row[self::camel($name)] = isset($stored[$name]);
		}
		$row['usedBy'] = isset($stored['if']) ? self::role($doc, $stored['if']) : null;
		return $row;
	}

	/** A `_vip<id>` port names an existing CARP virtual IP. */
	private static function requireCarpPorts(DOMDocument $doc, array $links): void {
		foreach ($links as $link) {
			$id = VirtualIp::parentId($link['port']);
			if ($id !== null && (array_column(array_filter(VirtualIps::entries($doc), static fn(array $row): bool => ($row['mode'] ?? '') === 'carp'), null, 'id')[$id] ?? null) === null) {
				throw new InvalidField('links', 'Link interface ' . $link['port'] . ' is not a CARP virtual IP.');
			}
		}
	}

	/** @return list<array<string,string>> */
	private static function links(string $type, mixed $input): array {
		if (!is_array($input) || !array_is_list($input) || $input === [] || count($input) > self::MAX_LINKS) {
			throw new InvalidField('links', 'Select the Link Interface(s): 1 to ' . self::MAX_LINKS . '.');
		}
		if ($type === 'ppp' && count($input) > 1) {
			throw new InvalidField('links', 'Multilink connections (MLPPP) using the PPP link type is not currently supported. Please select only one Link Interface.');
		}
		$links = $seen = [];
		foreach ($input as $index => $link) {
			$n = $index + 1;
			$port = trim((string)($link['port'] ?? ''));
			// A PPPoE, PPTP or L2TP link may use a CARP virtual IP as its port (1.2 `_vip<id>`): it runs on the CARP master only.
			$valid = $type === 'ppp' ? preg_match(self::MODEM_PORT, $port) === 1 : (InterfaceBinding::validDevice($port) || VirtualIp::parentId($port) !== null);
			if (!$valid || isset($seen[$port])) {
				throw new InvalidField('links', "Link $n: choose a " . ($type === 'ppp' ? 'modem port.' : 'network port once.'));
			}
			$seen[$port] = true;
			$row = ['port' => $port];
			foreach (self::LINK_FIELDS as $name) {
				$row[$name] = trim((string)($link[$name] ?? ''));
			}
			if (in_array($type, ['pptp', 'l2tp'], true)) {
				if ($row['localip'] !== '' && !TextFormat::Ipv4->accepts($row['localip'])) {
					throw new InvalidField('links', "A valid local IP address must be specified for $port.");
				}
				if ($row['localip'] !== '' && (!ctype_digit($row['subnet']) || (int)$row['subnet'] < 1 || (int)$row['subnet'] > 31)) {
					throw new InvalidField('links', "Enter a subnet from 1 through 31 for $port.");
				}
				if ($row['gateway'] === '' || !TextFormat::NetworkHost->accepts($row['gateway'])) {
					throw new InvalidField('links', "A valid gateway IP address OR hostname must be specified for $port.");
				}
			} elseif ($type === 'ppp') {
				foreach (['localip', 'gateway'] as $name) {
					if ($row[$name] !== '' && !TextFormat::Ipv4->accepts($row[$name])) {
						throw new InvalidField('links', "A valid local IP address must be specified for $port.");
					}
				}
				$row['subnet'] = '';
			} else {
				$row['localip'] = $row['subnet'] = $row['gateway'] = '';
			}
			if ($row['bandwidth'] !== '' && !TextFormat::DigitsOrEmpty->accepts($row['bandwidth'])) {
				throw new InvalidField('links', "The bandwidth value for $port must be an integer.");
			}
			foreach (['mtu' => 'MTU', 'mru' => 'MRU', 'mrru' => 'MRRU'] as $name => $label) {
				if ($row[$name] !== '' && (!TextFormat::DigitsOrEmpty->accepts($row[$name]) || (int)$row[$name] > 65535)) {
					throw new InvalidField('links', "The $label for $port must be a whole number.");
				}
				if ($name !== 'mrru' && $row[$name] !== '' && (int)$row[$name] < 576) {
					throw new InvalidField('links', "The $label for $port must be greater than 576 bytes.");
				}
			}
			$links[] = $row;
		}
		return $links;
	}

	private static function modem(array $values): array {
		$out = [];
		foreach (['phone' => 'phone', 'apn' => 'apn', 'apnum' => 'apnum', 'simpin' => 'simpin', 'pinWait' => 'pin-wait',
			'connectTimeout' => 'connect-timeout', 'country' => 'country', 'providerplan' => 'providerplan'] as $key => $name) {
			$value = trim((string)($values[$key] ?? ''));
			self::line($key, $value, 64);
			$out[$name] = $value === '' ? null : $value;
		}
		if ($out['phone'] === null) {
			throw new InvalidField('phone', 'Enter the Phone Number.');
		}
		if ($out['country'] !== null && preg_match('/\A[A-Za-z]{2}\z/', $out['country']) !== 1) {
			throw new InvalidField('country', 'Choose a country.');
		}
		foreach (['apnum' => 'apnum', 'pinWait' => 'pin-wait', 'connectTimeout' => 'connect-timeout'] as $key => $name) {
			if ($out[$name] !== null && !TextFormat::DigitsOrEmpty->accepts($out[$name])) {
				throw new InvalidField($key, 'Enter a whole number.');
			}
		}
		if ($out['simpin'] === null) {
			$out['pin-wait'] = null;
		}
		if ($out['apn'] === null) {
			$out['apnum'] = null;
		}
		$init = (string)($values['initstr'] ?? '');
		self::line('initstr', $init, 128);
		$out['initstr'] = $init === '' ? null : base64_encode($init);
		return $out;
	}

	/** @return array{type:string,item:list<string>}|null the cron fields minute hour mday month wday */
	private static function reset(array $values): ?array {
		$type = (string)($values['resetType'] ?? '');
		if ($type === '') {
			return null;
		}
		if ($type === 'preset') {
			$preset = (string)($values['resetPreset'] ?? '');
			if (!isset(self::PRESETS[$preset])) {
				throw new InvalidField('resetPreset', 'Choose a reset frequency.');
			}
			return ['type' => 'preset', 'item' => self::PRESETS[$preset]];
		}
		if ($type !== 'custom') {
			throw new InvalidField('resetType', 'Select a reset timing type.');
		}
		$hour = trim((string)($values['resetHour'] ?? ''));
		$minute = trim((string)($values['resetMinute'] ?? ''));
		$date = trim((string)($values['resetDate'] ?? ''));
		if ($hour !== '' && (!ctype_digit($hour) || strlen($hour) > 2 || (int)$hour > 23)) {
			throw new InvalidField('resetHour', 'A valid PPPoE reset hour must be specified (0-23).');
		}
		if ($minute !== '' && (!ctype_digit($minute) || strlen($minute) > 2 || (int)$minute > 59)) {
			throw new InvalidField('resetMinute', 'A valid PPPoE reset minute must be specified (0-59).');
		}
		[$mday, $month] = ['*', '*'];
		if ($date !== '') {
			if (preg_match('#\A([0-9]{1,2})/([0-9]{1,2})/([0-9]{4})\z#', $date, $m) !== 1 || (int)$m[1] < 1 || (int)$m[1] > 12
				|| (int)$m[2] < 1 || (int)$m[2] > 31) {
				throw new InvalidField('resetDate', 'A valid PPPoE reset date must be specified (mm/dd/yyyy).');
			}
			[$mday, $month] = [(string)(int)$m[2], (string)(int)$m[1]];
		}
		return ['type' => 'custom', 'item' => [$minute === '' ? '*' : (string)(int)$minute, $hour === '' ? '*' : (string)(int)$hour, $mday, $month, '*']];
	}

	private static function readReset(DOMDocument $doc, string $device, string $type): array {
		$out = ['resetType' => in_array($type, ['custom', 'preset'], true) ? $type : '', 'resetHour' => '0', 'resetMinute' => '0',
			'resetDate' => '', 'resetPreset' => ''];
		$item = self::cronItem($doc, $device);
		if ($out['resetType'] === '' || $item === null) {
			return $out;
		}
		$f = static fn(string $name): string => self::text($item, $name) ?? '*';
		$fields = [$f('minute'), $f('hour'), $f('mday'), $f('month'), $f('wday')];
		if ($out['resetType'] === 'preset') {
			foreach (self::PRESETS as $name => $pattern) {
				if ($pattern === $fields) {
					$out['resetPreset'] = $name;
				}
			}
			return $out;
		}
		$out['resetMinute'] = $fields[0] === '*' ? '' : $fields[0];
		$out['resetHour'] = $fields[1] === '*' ? '' : $fields[1];
		if ($fields[2] !== '*' && $fields[3] !== '*') {
			$out['resetDate'] = $fields[3] . '/' . $fields[2] . '/' . date('Y');
		}
		return $out;
	}

	private static function writeReset(DOMDocument $doc, ?string $oldDevice, string $device, ?array $reset): void {
		foreach (array_unique(array_filter([$oldDevice, $device])) as $name) {
			$item = self::cronItem($doc, $name);
			$item?->parentNode->removeChild($item);
		}
		if ($reset === null) {
			return;
		}
		$path = new DOMXPath($doc);
		$cron = $path->query('/freesense/cron')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('cron'));
		$item = $cron->appendChild($doc->createElement('item'));
		[$minute, $hour, $mday, $month, $wday] = $reset['item'];
		foreach (['minute' => $minute, 'hour' => $hour, 'mday' => $mday, 'month' => $month, 'wday' => $wday, 'who' => 'root',
			'command' => self::resetCommand($device)] as $name => $value) {
			$item->appendChild($doc->createElement($name))->textContent = $value;
		}
	}

	public static function resetCommand(string $device): string {
		return '/var/etc/pppoe_restart_' . $device;
	}

	/** @return list<array{device:string,schedule:list<string>}> the pinned reset items of PPPoE links in use */
	public static function resetSchedules(DOMDocument $doc): array {
		$out = [];
		foreach (self::elements($doc) as $element) {
			$device = self::text($element, 'if') ?? '';
			if (self::text($element, 'type') !== 'pppoe' || !in_array(self::text($element, 'pppoe-reset-type'), ['custom', 'preset'], true)
				|| ($item = self::cronItem($doc, $device)) === null || self::role($doc, $device) === null) {
				continue;
			}
			$schedule = [];
			foreach (['minute', 'hour', 'mday', 'month', 'wday'] as $name) {
				$value = self::text($item, $name) ?? '*';
				if (preg_match('/\A(?:\*|[0-9]{1,2})\z/', $value) !== 1) {
					continue 2;
				}
				$schedule[] = $value;
			}
			$out[] = ['device' => $device, 'schedule' => $schedule];
		}
		return $out;
	}

	private static function cronItem(DOMDocument $doc, string $device): ?DOMElement {
		if ($device === '') {
			return null;
		}
		foreach ((new DOMXPath($doc))->query('/freesense/cron/item') as $item) {
			if ($item instanceof DOMElement && trim(self::text($item, 'command') ?? '') === self::resetCommand($device)) {
				return $item;
			}
		}
		return null;
	}

	private static function nextId(DOMDocument $doc): string {
		$used = array_map(static fn(DOMElement $element): string => self::text($element, 'ptpid') ?? '', self::elements($doc));
		$id = 0;
		while (in_array((string)$id, $used, true)) {
			$id++;
		}
		return (string)$id;
	}

	private static function line(string $field, string $value, int $max): void {
		if (strlen($value) > $max || !TextFormat::PrintableLine->accepts($value)) {
			throw new InvalidField($field, "Enter at most $max printable characters.");
		}
	}

	private static function camel(string $name): string {
		return match ($name) {
			'pppoe-multilink-over-singlelink' => 'multilinkSingle', 'mtu-override' => 'mtuOverride', default => $name,
		};
	}

	/** @return list<DOMElement> */
	private static function elements(DOMDocument $doc): array {
		$out = [];
		foreach ((new DOMXPath($doc))->query('/freesense/ppps/ppp') as $element) {
			if ($element instanceof DOMElement) {
				$out[] = $element;
			}
		}
		return $out;
	}

	private static function element(DOMDocument $doc, string $id): ?DOMElement {
		if (preg_match('/\A(?:0|[1-9][0-9]{0,3})\z/', $id) !== 1) {
			return null;
		}
		foreach (self::elements($doc) as $element) {
			if (self::text($element, 'ptpid') === $id) {
				return $element;
			}
		}
		return null;
	}

	private static function container(DOMDocument $doc): DOMElement {
		return (new DOMXPath($doc))->query('/freesense/ppps')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('ppps'));
	}

	public static function text(DOMElement $element, string $name): ?string {
		foreach ($element->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				return $child->textContent;
			}
		}
		return null;
	}
}
