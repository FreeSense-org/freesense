<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\Dhcp4ClientSettings;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceIpv6Settings;
use FreeSense\Network\Interfaces\InterfaceSettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The per-interface page: description, enable and IPv4 configuration of one assigned interface. */
enum InterfaceSettingsForm: string implements SystemCommand {
	case Save = 'saveInterface';

	public const string PAGE = '/interfaces/settings';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string ID_PATTERN = '(?:wan|lan|opt[1-9][0-9]{0,2})';

	public function path(): string {
		return self::PATH . '/save';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditWanSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface'],
			'enable' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable interface'],
			'descr' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => InterfaceAssignments::DESCRIPTION_MAX, 'label' => 'Description'],
			'type' => ['type' => 'enum', 'choices' => InterfaceSettings::TYPES, 'required' => true, 'label' => 'IPv4 Configuration Type'],
			'cidr' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 18, 'label' => 'IPv4 Address'],
			'gateway' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 15, 'label' => 'IPv4 Upstream Gateway'],
			'blockpriv' => ['type' => 'boolean', 'required' => true, 'label' => 'Block private networks and loopback addresses'],
			'blockbogons' => ['type' => 'boolean', 'required' => true, 'label' => 'Block bogon networks'],
		] + self::ipv6Fields() + self::pppFields() + self::linkFields() + self::dhcp4Fields();
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/**
	 * The PPP, PPPoE and PPTP/L2TP sections of the pinned page (D4), sent only with a PPP type. Advanced and MLPPP options stay
	 * in Interfaces > PPPs. Optional members are left out; an empty password or secret keeps the stored one.
	 */
	public static function pppFields(): array {
		$m = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'label' => $label]
			+ ($format === null ? [] : ['format' => $format]);
		return [
			'ppp' => ['type' => 'record', 'required' => false, 'label' => 'PPP Configuration', 'fields' => [
				'port' => $m('Modem port', 32), 'username' => $m('Username', 128, 'printableLine'), 'password' => $m('Password', 128),
				'secret' => $m('Shared Secret', 128), 'provider' => $m('Service name', 128, 'printableLine'), 'hostuniq' => $m('Host-Uniq', 64),
				'ondemand' => ['type' => 'boolean', 'required' => false, 'label' => 'Dial on demand'], 'idletimeout' => $m('Idle timeout', 10, 'digitsOrEmpty'),
				'localip' => $m('Local IP address', 15, 'ipv4OrEmpty'), 'subnet' => $m('Subnet', 2, 'digitsOrEmpty'),
				'gateway' => $m('Remote IP address', 253, 'networkHostOrEmpty'), 'phone' => $m('Phone number', 64, 'printableLine'),
				'apn' => $m('Access Point Name', 64, 'printableLine'), 'country' => $m('Country', 2), 'providerplan' => $m('Plan', 128, 'printableLine')]],
			'pppReset' => ['type' => 'record', 'required' => false, 'label' => 'Periodic reset', 'fields' => [
				'type' => ['type' => 'enum', 'required' => true, 'choices' => ['', 'custom', 'preset'], 'label' => 'Periodic reset'],
				'hour' => $m('Reset hour', 2, 'digitsOrEmpty'), 'minute' => $m('Reset minute', 2, 'digitsOrEmpty'), 'date' => $m('Reset date', 10),
				'preset' => ['type' => 'enum', 'required' => false, 'choices' => ['', 'monthly', 'weekly', 'daily', 'hourly'], 'label' => 'cron based reset']]],
		];
	}

	/** Link Settings of the pinned page. Optional: a save without them keeps the stored values. */
	public static function linkFields(): array {
		$text = static fn(string $label, int $max): array => ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'label' => $label];
		return ['spoofmac' => $text('MAC Address', 17), 'mtu' => $text('MTU', 5), 'mss' => $text('MSS', 5), 'mediaopt' => $text('Speed and Duplex', 96)];
	}

	/** DHCP Client Configuration and Lease Requirements and Requests of the pinned page, with its element names. */
	public static function dhcp4Fields(): array {
		$labels = ['adv_dhcp_config_advanced' => 'Advanced Configuration (DHCPv4)', 'adv_dhcp_config_file_override' => 'Configuration Override (DHCPv4)',
			'dhcpvlanenable' => 'Enable dhcpclient VLAN Priority tagging', 'dhcphostname' => 'Hostname', 'alias-address' => 'Alias IPv4 address',
			'alias-subnet' => 'Alias subnet bits', 'dhcprejectfrom' => 'Reject leases from', 'adv_dhcp_pt_values' => 'Presets', 'adv_dhcp_pt_timeout' => 'Timeout',
			'adv_dhcp_pt_retry' => 'Retry', 'adv_dhcp_pt_select_timeout' => 'Select timeout', 'adv_dhcp_pt_reboot' => 'Reboot',
			'adv_dhcp_pt_backoff_cutoff' => 'Backoff cutoff', 'adv_dhcp_pt_initial_interval' => 'Initial interval', 'adv_dhcp_send_options' => 'Send options',
			'adv_dhcp_request_options' => 'Request options', 'adv_dhcp_required_options' => 'Require options', 'adv_dhcp_option_modifiers' => 'Option modifiers',
			'adv_dhcp_config_file_override_path' => 'Configuration File Override', 'dhcpcvpt' => 'DHCP VLAN Priority'];
		$fields = [];
		foreach (Dhcp4ClientSettings::FLAGS as $name) {
			$fields[$name] = ['type' => 'boolean', 'required' => false, 'label' => $labels[$name]];
		}
		foreach (Dhcp4ClientSettings::TEXTS as $name => $max) {
			$fields[$name] = ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'label' => $labels[$name]];
		}
		return $fields;
	}

	/** The IPv6 Configuration Type and the DHCP6, SLAAC and Track IPv6 Interface fields, with the pinned 1.2 names and labels. */
	public static function ipv6Fields(): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $name, string $label): array => ['type' => 'string', 'required' => true, 'minBytes' => 0,
			'maxBytes' => InterfaceIpv6Settings::TEXT_LIMITS[$name], 'label' => $label];
		return [
			'type6' => ['type' => 'enum', 'choices' => InterfaceIpv6Settings::TYPES, 'required' => true, 'label' => 'IPv6 Configuration Type'],
			'adv_dhcp6_config_advanced' => $flag('Advanced Configuration'),
			'adv_dhcp6_config_file_override' => $flag('Configuration Override'),
			'dhcp6usev4iface' => $flag('Use IPv4 connectivity as parent interface'),
			'dhcp6prefixonly' => $flag('Request only an IPv6 prefix'),
			'dhcp6-ia-pd-len' => ['type' => 'enum', 'choices' => array_map('strval', array_keys(InterfaceIpv6Settings::PD_LENGTHS)),
				'required' => true, 'label' => 'DHCPv6 Prefix Delegation size'],
			'dhcp6-ia-pd-send-hint' => $flag('Send IPv6 prefix hint'),
			'dhcp6withoutra' => $flag('Do not wait for a RA'),
			'dhcp6vlanenable' => $flag('Enable dhcp6c VLAN Priority tagging'),
			'dhcp6cvpt' => ['type' => 'enum', 'choices' => array_map('strval', array_keys(InterfaceIpv6Settings::VLAN_PRIORITIES)), 'required' => true, 'label' => 'VLAN Prio'],
			'adv_dhcp6_config_file_override_path' => $text('adv_dhcp6_config_file_override_path', 'Configuration File Override'),
			'adv_dhcp6_interface_statement_information_only_enable' => $flag('Information only'),
			'adv_dhcp6_interface_statement_send_options' => $text('adv_dhcp6_interface_statement_send_options', 'Send options'),
			'adv_dhcp6_interface_statement_request_options' => $text('adv_dhcp6_interface_statement_request_options', 'Request Options'),
			'adv_dhcp6_interface_statement_script' => $text('adv_dhcp6_interface_statement_script', 'Scripts'),
			'adv_dhcp6_id_assoc_statement_address_enable' => $flag('Non-Temporary Address Allocation'),
			'adv_dhcp6_id_assoc_statement_address_id' => $text('adv_dhcp6_id_assoc_statement_address_id', 'id-assoc na ID'),
			'adv_dhcp6_id_assoc_statement_address' => $text('adv_dhcp6_id_assoc_statement_address', 'IPv6 address'),
			'adv_dhcp6_id_assoc_statement_address_pltime' => $text('adv_dhcp6_id_assoc_statement_address_pltime', 'Address pltime'),
			'adv_dhcp6_id_assoc_statement_address_vltime' => $text('adv_dhcp6_id_assoc_statement_address_vltime', 'Address vltime'),
			'adv_dhcp6_id_assoc_statement_prefix_enable' => $flag('Prefix Delegation'),
			'adv_dhcp6_id_assoc_statement_prefix_id' => $text('adv_dhcp6_id_assoc_statement_prefix_id', 'id-assoc pd ID'),
			'adv_dhcp6_id_assoc_statement_prefix' => $text('adv_dhcp6_id_assoc_statement_prefix', 'IPv6 prefix'),
			'adv_dhcp6_id_assoc_statement_prefix_pltime' => $text('adv_dhcp6_id_assoc_statement_prefix_pltime', 'Prefix pltime'),
			'adv_dhcp6_id_assoc_statement_prefix_vltime' => $text('adv_dhcp6_id_assoc_statement_prefix_vltime', 'Prefix vltime'),
			'adv_dhcp6_prefix_interface_statement_sla_id' => $text('adv_dhcp6_prefix_interface_statement_sla_id', 'Prefix Interface sla-id'),
			'adv_dhcp6_prefix_interface_statement_sla_len' => $text('adv_dhcp6_prefix_interface_statement_sla_len', 'sla-len'),
			'adv_dhcp6_prefix_selected_interface' => $text('adv_dhcp6_prefix_selected_interface', 'Prefix Interface'),
			'adv_dhcp6_authentication_statement_authname' => $text('adv_dhcp6_authentication_statement_authname', 'Authname'),
			'adv_dhcp6_authentication_statement_protocol' => $text('adv_dhcp6_authentication_statement_protocol', 'Protocol'),
			'adv_dhcp6_authentication_statement_algorithm' => $text('adv_dhcp6_authentication_statement_algorithm', 'Algorithm'),
			'adv_dhcp6_authentication_statement_rdm' => $text('adv_dhcp6_authentication_statement_rdm', 'RDM'),
			'adv_dhcp6_key_info_statement_keyname' => $text('adv_dhcp6_key_info_statement_keyname', 'Keyname'),
			'adv_dhcp6_key_info_statement_realm' => $text('adv_dhcp6_key_info_statement_realm', 'Realm'),
			'adv_dhcp6_key_info_statement_keyid' => $text('adv_dhcp6_key_info_statement_keyid', 'KeyID'),
			InterfaceIpv6Settings::SECRET => $text(InterfaceIpv6Settings::SECRET, 'Secret') + ['sensitive' => true],
			'adv_dhcp6_key_info_statement_expire' => $text('adv_dhcp6_key_info_statement_expire', 'Expire'),
			'slaacusev4iface' => $flag('Use IPv4 connectivity as parent interface (SLAAC)'),
			'prefix-6rd' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 43, 'label' => '6RD Prefix'],
			'gateway-6rd' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 15, 'label' => '6RD Border relay'],
			'prefix-6rd-v4plen' => ['type' => 'enum', 'choices' => array_map('strval', range(0, 32)), 'required' => true, 'label' => '6RD IPv4 Prefix length'],
			'track6-interface' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 32, 'label' => 'IPv6 Interface'],
			'track6-prefix-id--hex' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 8, 'label' => 'IPv6 Prefix ID'],
		];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?SnapshotCollector $collector = null): array {
		$collector ??= new SnapshotCollector();
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($store, $authorize, $values, $collector): array {
				$authorize($doc);
				$devices = $collector->collect()->devices;
				$state = (new InterfaceSettings())->save($doc, $values['role'], $values, $devices, new WanAddress($store, $collector));
				return $state + ['message' => 'Saved ' . $state['label'] . '. IPv4 changes take effect at next start.'];
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', 'The interface changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		}
	}
}
