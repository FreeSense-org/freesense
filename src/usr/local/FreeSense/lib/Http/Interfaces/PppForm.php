<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Ppp\PppLink;
use FreeSense\Network\Ppp\PppLinks;
use FreeSense\Network\Ppp\PppResetSchedule;
use InvalidArgumentException;
use RuntimeException;

/**
 * Interfaces > PPPs: add, edit and delete `ppps/ppp` links; Connect restarts the links that assigned interfaces use. Connect and
 * Disconnect of one interface are the pinned Status > Interfaces buttons of a PPP interface.
 */
enum PppForm: string implements SystemCommand {
	case Create = 'createPpp';
	case Edit = 'editPpp';
	case Remove = 'removePpp';
	case Apply = 'applyPpp';
	case ConnectLink = 'connectPppLink';
	case DisconnectLink = 'disconnectPppLink';

	public const string PAGE = '/interfaces/ppps';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string ID_PATTERN = '(?:0|[1-9][0-9]{0,3})';

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Apply => '/apply', self::ConnectLink => '/connect', self::DisconnectLink => '/disconnect' };
	}

	public function permission(): ApiPermission {
		return match ($this) { self::Create, self::Edit => ApiPermission::EditPpp, default => ApiPermission::ManagePpps };
	}

	/** The editor fields (pinned interfaces_ppps_edit.php names in camelCase). Optional values are empty strings. */
	public static function fields(): array {
		$text = static fn(string $label, int $max = 128, ?string $format = 'printableLine'): array =>
			['type' => 'string', 'required' => true, 'maxBytes' => $max, 'label' => $label] + ($format === null ? [] : ['format' => $format]);
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$member = static fn(string $label, int $max, string $format): array => ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'format' => $format, 'label' => $label];
		return [
			'type' => ['type' => 'enum', 'required' => true, 'choices' => PppLinks::TYPES, 'label' => 'Link Type'],
			'links' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => PppLinks::MAX_LINKS, 'label' => 'Link Interface(s)',
				'items' => ['type' => 'record', 'fields' => [
					'port' => ['type' => 'string', 'required' => true, 'maxBytes' => 32, 'label' => 'Link interface'],
					'localip' => $member('Local IP', 15, 'ipv4OrEmpty'), 'subnet' => $member('Subnet', 2, 'digitsOrEmpty'),
					'gateway' => $member('Gateway IP or hostname', 253, 'networkHostOrEmpty'), 'bandwidth' => $member('Bandwidth', 10, 'digitsOrEmpty'),
					'mtu' => $member('MTU', 5, 'digitsOrEmpty'), 'mru' => $member('MRU', 5, 'digitsOrEmpty'), 'mrru' => $member('MRRU', 5, 'digitsOrEmpty')]]],
			'descr' => $text('Description'),
			'username' => $text('Username'),
			'password' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'Password'],
			'secret' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'Shared Secret'],
			'clearSecret' => $flag('Remove the shared secret'),
			'phone' => $text('Phone number', 64), 'apn' => $text('Access Point Name (APN)', 64), 'apnum' => $text('APN number (optional)', 3, 'digitsOrEmpty'),
			'simpin' => $text('SIM PIN', 16), 'pinWait' => $text('SIM PIN wait', 4, 'digitsOrEmpty'), 'initstr' => $text('Init string'),
			'connectTimeout' => $text('Connection Timeout', 4, 'digitsOrEmpty'), 'country' => $text('Country', 2), 'providerplan' => $text('Plan', 128),
			'uptime' => $flag('Uptime logging'),
			'provider' => $text('Service name'),
			'nullService' => $flag('Configure NULL service name'),
			'hostuniq' => $text('Host-Uniq', 64),
			'resetType' => ['type' => 'enum', 'required' => true, 'choices' => ['', 'custom', 'preset'], 'label' => 'Periodic Reset'],
			'resetHour' => $text('Reset hour', 2, 'digitsOrEmpty'), 'resetMinute' => $text('Reset minute', 2, 'digitsOrEmpty'),
			'resetDate' => $text('Reset date (mm/dd/yyyy)', 10),
			'resetPreset' => ['type' => 'enum', 'required' => true, 'choices' => ['', 'monthly', 'weekly', 'daily', 'hourly'], 'label' => 'Reset frequency'],
			'ondemand' => $flag('Dial On Demand'), 'idletimeout' => $text('Idle Timeout', 10, 'digitsOrEmpty'),
			'vjcomp' => $flag('Disable vjcomp (compression, auto-negotiated by default)'),
			'tcpmssfix' => $flag('Disable tcpmssfix (enabled by default)'),
			'shortseq' => $flag('Disable shortseq (auto-negotiated by default)'),
			'acfcomp' => $flag('Disable ACF compression (auto-negotiated by default)'),
			'protocomp' => $flag('Disable Protocol compression (auto-negotiated by default)'),
			'multilinkSingle' => $flag('Multilink extensions over single link'),
			'mtuOverride' => $flag('Force MTU value to a known higher value'),
		];
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::ConnectLink || $this === self::DisconnectLink) {
			$fields = ['role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface']];
		} elseif ($this !== self::Create && $this !== self::Apply) {
			$fields['id'] = ['type' => 'string', 'required' => true, 'maxBytes' => 4, 'format' => 'digitsOrEmpty', 'label' => 'PPP'];
		}
		if ($this === self::Create || $this === self::Edit) {
			$fields += self::fields();
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Apply) {
			$schema['confirmation'] = 'Connect the PPP links of the assigned interfaces with the saved settings? A running link is reconnected when its settings changed.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($this === self::ConnectLink || $this === self::DisconnectLink) {
				return $store->withLockedDocument(function (DOMDocument $doc) use ($values, $authorize): array {
					$authorize($doc);
					$role = (string)$values['role'];
					if (!in_array($role, PppLink::roles($doc), true)) {
						throw new FormError(422, 'invalid_fields', 'This interface does not use a PPP link.', ['role' => 'This interface does not use a PPP link.']);
					}
					if (PHP_OS !== 'FreeBSD') {
						throw new FormError(503, 'service_unavailable', 'PPP links require FreeBSD.');
					}
					$link = new PppLink();
					if ($this === self::DisconnectLink) {
						$link->stop($role);
						return ['message' => 'Disconnected the PPP link of ' . strtoupper($role) . '. Use Connect to start it again.'];
					}
					return ['message' => $link->configure($doc, $role)];
				});
			}
			if ($this === self::Apply) {
				return $store->withLockedDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
					$authorize($doc);
					if (!hash_equals(PppLinks::revision($doc), $values['revision'])) {
						throw new DomainException('The PPP settings changed. Refresh before connecting.');
					}
					if (PHP_OS !== 'FreeBSD') {
						throw new FormError(503, 'service_unavailable', 'PPP links require FreeBSD.');
					}
					$link = new PppLink();
					$messages = [];
					foreach (PppLink::roles($doc) as $role) {
						try {
							$messages[] = $link->configure($doc, $role);
						} catch (RuntimeException | InvalidArgumentException $error) {
							$messages[] = "$role: " . $error->getMessage();
						}
					}
					(new PppResetSchedule())->write($doc);
					return ['message' => $messages === [] ? 'No interface uses a PPP link.' : implode(' ', $messages)];
				});
			}
			$remove = $this === self::Remove;
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize, $remove): array {
				$authorize($doc);
				$revision = $values['revision'];
				$id = $values['id'] ?? null;
				unset($values['revision'], $values['id']);
				return $remove ? PppLinks::remove($doc, $revision, (string)$id) : PppLinks::save($doc, $revision, $id, $values);
			});
		} catch (FormError $error) {
			throw $error;
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, self::fields() + ['id' => ['label' => 'PPP']], 'Check the PPP settings.');
		}
	}

	public static function listing(DOMDocument $doc): ManagementResponse {
		$status = [];
		if (PHP_OS === 'FreeBSD') {
			try {
				foreach ((new PppLink())->status($doc) as $row) {
					$status[$row['device'] ?? $row['role']] = $row;
				}
			} catch (\Throwable) {
				$status = [];
			}
		}
		return new ManagementResponse(200, ['data' => PppLinks::draft($doc) + ['status' => $status]]);
	}

	public static function editor(DOMDocument $doc, string $path, array $query = []): ManagementResponse {
		$row = null;
		if ($path !== self::PATH . '/edit') {
			$row = PppLinks::find($doc, basename($path));
			if ($row === null) {
				return ManagementResponse::error(404, 'not_found', 'The selected PPP is unavailable.');
			}
		}
		$data = ['revision' => PppLinks::revision($doc), 'row' => $row, 'ports' => self::ports($doc)] + (new \FreeSense\Network\Ppp\MobileProviders())->forQuery($query);
		return new ManagementResponse(200, ['data' => $data]);
	}

	/** Link choices: network ports (pinned get_interface_ports()) and modem devices (pinned build_port_list()). */
	public static function ports(DOMDocument $doc): array {
		$network = [];
		try {
			foreach ((new \FreeSense\Network\Diagnostics\SnapshotCollector())->collect()->devices as $name => $device) {
				$physical = isset($device['mac']) && preg_match(\FreeSense\Network\Nic\NicInventory::VIRTUAL, $name) !== 1;
				if (\FreeSense\Network\Interfaces\InterfaceBinding::validDevice($name) && ($physical || preg_match('/\A(?:vlan|lagg)[0-9]/', $name) === 1)) {
					$network[] = $name;
				}
			}
		} catch (\Throwable) {
			$network = [];
		}
		// VLANs, QinQs and LAGGs (their names carry dots) are ports too, as 1.2 offered them for PPPoE.
		foreach (array_keys(\FreeSense\Network\Devices\DeviceCatalog::configured($doc)) as $name) {
			if (preg_match('/\A(?:bridge|gif|gre)[0-9]/', (string)$name) !== 1) {
				$network[] = (string)$name;
			}
		}
		// Ports named by assigned interfaces stay selectable while they are absent (a removed NIC, a VM without its card).
		foreach ((new \DOMXPath($doc))->query('/freesense/interfaces/*/if') as $node) {
			$name = trim($node->textContent);
			if (\FreeSense\Network\Interfaces\InterfaceBinding::validDevice($name) && preg_match('/\A(?:pppoe|pptp|l2tp|ppp|ovpn|ipsec|gif|gre|lo)[0-9]/', $name) !== 1) {
				$network[] = $name;
			}
		}
		$network = array_values(array_unique($network));
		$modems = [];
		foreach ([...(glob('/dev/cua*') ?: []), ...(glob('/dev/modem*') ?: [])] as $port) {
			if (preg_match('/\.(?:lock|init)\z/', $port) !== 1) {
				$modems[] = $port;
			}
		}
		sort($network);
		// CARP virtual IPs (1.2 `_vip<id>`): the link then runs on the CARP master only.
		$carp = [];
		try {
			foreach (\FreeSense\Network\VirtualIp\VirtualIps::entries($doc) as $vip) {
				if ($vip['mode'] === 'carp') {
					$carp[] = ['value' => '_vip' . $vip['id'], 'address' => $vip['address'], 'role' => strtoupper($vip['role']), 'vhid' => $vip['vhid']];
				}
			}
		} catch (\Throwable) {
			$carp = [];
		}
		return ['network' => $network, 'modem' => $modems, 'carp' => $carp];
	}
}
