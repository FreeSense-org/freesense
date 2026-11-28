<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use FreeSense\Http\FormError;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use FreeSense\Vpn\OpenVpn\ClientEditor;
use FreeSense\Vpn\OpenVpn\EditorErrors;
use FreeSense\Vpn\OpenVpn\EditorOptions;
use FreeSense\Vpn\OpenVpn\FieldRules;
use FreeSense\Vpn\OpenVpn\InstanceSupervisor;
use FreeSense\Vpn\OpenVpn\OpenVpnService;
use FreeSense\Vpn\OpenVpn\OverrideEditor;
use FreeSense\Vpn\OpenVpn\ServerEditor;
use RuntimeException;
use Throwable;

/**
 * The command descriptors and the shared transaction of the three VPN > OpenVPN editors. Field names are the pinned form
 * names; choices that depend on the configuration (interfaces, certificates, backends) are checked by the editors.
 */
final class OpenVpnFields {
	public const array BOOLEANS_SERVER = ['disable', 'tlsauth_enable', 'autotls_enable', 'ocspcheck', 'autokey_enable', 'strictusercn', 'remote_cert_tls',
		'serverbridge_dhcp', 'serverbridge_routegateway', 'gwredir', 'gwredir6', 'compression_push', 'passtos', 'client2client', 'duplicate_cn', 'dynamic_ip',
		'dns_domain_enable', 'dns_server_enable', 'push_blockoutsidedns', 'push_register_dns', 'ntp_server_enable', 'netbios_enable', 'wins_server_enable',
		'nbdd_server_enable', 'ping_push', 'ping_action_push', 'username_as_common_name', 'udp_fast_io'];
	public const array BOOLEANS_CLIENT = ['disable', 'autokey_enable', 'tlsauth_enable', 'autotls_enable', 'remote_cert_tls', 'auth-retry-none',
		'route_no_pull', 'route_no_exec', 'dns_add', 'passtos', 'udp_fast_io', 'auth_pass_clear', 'proxy_passwd_clear'];
	public const array BOOLEANS_OVERRIDE = ['disable', 'block', 'keep_minimal', 'gwredir', 'gwredir6', 'dns_domain_enable', 'dns_server_enable',
		'push_blockoutsidedns', 'push_register_dns', 'ntp_server_enable', 'netbios_enable', 'wins_server_enable', 'nbdd_server_enable'];

	/** @return array<string,array<string,mixed>> */
	public static function server(): array {
		$fields = self::common(self::BOOLEANS_SERVER) + [
			'mode' => self::enum(ServerEditor::MODES, 'Server mode'),
			'authmode' => ['type' => 'list', 'required' => true, 'maxItems' => 16, 'unique' => true, 'label' => 'Backend for authentication',
				'items' => ['type' => 'string', 'maxBytes' => 128]],
			'dev_mode' => self::enum(ServerEditor::DEV_MODES, 'Device mode'),
			'protocol' => self::enum(ServerEditor::PROTOCOLS, 'Protocol'),
			'interface' => self::text(160, 'Interface', true),
			'local_port' => self::text(5, 'Local port', true),
			'tls' => self::text(4096, 'TLS key'), 'tls_type' => self::enum(ServerEditor::TLS_MODES, 'TLS key usage mode', false),
			'tlsauth_keydir' => self::enum(ServerEditor::KEY_DIRECTIONS, 'TLS key direction', false),
			'caref' => self::text(32, 'Peer certificate authority'), 'crlref' => self::text(32, 'Peer certificate revocation list'),
			'ocspurl' => self::text(2000, 'OCSP URL'), 'certref' => self::text(32, 'Server certificate'),
			'dh_length' => self::enum(ServerEditor::DH_LENGTHS, 'DH parameter length', false), 'ecdh_curve' => self::text(64, 'ECDH curve'),
			'shared_key' => self::text(4096, 'Shared key'),
			'data_ciphers' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => 32, 'unique' => true, 'label' => 'Data encryption algorithms',
				'items' => ['type' => 'string', 'maxBytes' => 64]],
			'data_ciphers_fallback' => self::text(64, 'Fallback data encryption algorithm', true), 'digest' => self::text(64, 'Auth digest algorithm', true),
			'cert_depth' => self::enum(ServerEditor::CERT_DEPTHS, 'Certificate depth', false),
			'tunnel_network' => self::text(64, 'IPv4 tunnel network'), 'tunnel_networkv6_type' => self::enum(['' => '', 'track6' => 'track6'], 'IPv6 tunnel type', false),
			'tunnel_networkv6' => self::text(64, 'IPv6 tunnel network'), 'tunnel_track6_interface' => self::text(32, 'IPv6 interface'),
			'tunnel_track6_prefix_id' => self::text(16, 'IPv6 prefix ID'), 'serverbridge_interface' => self::text(160, 'Bridge interface'),
			'serverbridge_dhcp_start' => self::text(45, 'Server bridge DHCP start'), 'serverbridge_dhcp_end' => self::text(45, 'Server bridge DHCP end'),
			'local_network' => self::text(1024, 'IPv4 local network(s)'), 'local_networkv6' => self::text(1024, 'IPv6 local network(s)'),
			'remote_network' => self::text(1024, 'IPv4 remote network(s)'), 'remote_networkv6' => self::text(1024, 'IPv6 remote network(s)'),
			'allow_compression' => self::enum(ServerEditor::ALLOW_COMPRESSION, 'Allow compression', false),
			'compression' => self::enum(ServerEditor::COMPRESSION, 'Compression', false),
			'maxclients' => self::text(9, 'Concurrent connections'), 'connlimit' => self::text(9, 'Duplicate connection limit'),
			'topology' => self::enum(ServerEditor::TOPOLOGIES, 'Topology'),
			'exit_notify' => self::enum(ServerEditor::EXIT_NOTIFY, 'Exit notify', false),
		] + self::pushed();
		return $fields;
	}

	/** @return array<string,array<string,mixed>> */
	public static function client(): array {
		return self::common(self::BOOLEANS_CLIENT) + [
			'mode' => self::enum(ClientEditor::MODES, 'Server mode'),
			'dev_mode' => self::enum(ServerEditor::DEV_MODES, 'Device mode'),
			'protocol' => self::enum(ServerEditor::PROTOCOLS, 'Protocol'),
			'interface' => self::text(160, 'Interface', true),
			'local_port' => self::text(5, 'Local port'),
			'server_addr' => self::text(253, 'Server host or address', true), 'server_port' => self::text(5, 'Server port', true),
			'proxy_addr' => self::text(253, 'Proxy host or address'), 'proxy_port' => self::text(5, 'Proxy port'),
			'proxy_authtype' => self::enum(ClientEditor::PROXY_AUTH, 'Proxy Authentication', false), 'proxy_user' => self::text(128, 'Username'),
			'proxy_passwd' => self::secret('Password'), 'caref' => self::text(32, 'Peer Certificate Authority'),
			'crlref' => self::text(32, 'Peer Certificate Revocation list'), 'certref' => self::text(32, 'Client Certificate'),
			'shared_key' => self::text(4096, 'Shared Key'), 'tls' => self::text(4096, 'TLS Key'),
			'tls_type' => self::enum(ServerEditor::TLS_MODES, 'TLS Key Usage Mode', false),
			'tlsauth_keydir' => self::enum(ServerEditor::KEY_DIRECTIONS, 'TLS keydir direction', false),
			'auth_user' => self::text(128, 'Username'), 'auth_pass' => self::secret('Password'),
			'data_ciphers' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => 32, 'unique' => true, 'label' => 'Data Encryption Algorithms',
				'items' => ['type' => 'string', 'maxBytes' => 64]],
			'data_ciphers_fallback' => self::text(64, 'Fallback Data Encryption Algorithm', true), 'digest' => self::text(64, 'Auth digest algorithm', true),
			'tunnel_network' => self::text(64, 'IPv4 Tunnel Network'), 'tunnel_networkv6' => self::text(64, 'IPv6 Tunnel Network'),
			'remote_network' => self::text(1024, 'IPv4 Remote network(s)'), 'remote_networkv6' => self::text(1024, 'IPv6 Remote network(s)'),
			'topology' => self::enum(ServerEditor::TOPOLOGIES, 'Topology'), 'use_shaper' => self::text(16, 'Limit outgoing bandwidth'),
			'allow_compression' => self::enum(ServerEditor::ALLOW_COMPRESSION, 'Allow Compression', false),
			'compression' => self::enum(ServerEditor::COMPRESSION, 'Compression', false),
			'exit_notify' => self::enum(ClientEditor::EXIT_NOTIFY, 'Exit Notify', false),
		];
	}

	/** @return array<string,array<string,mixed>> */
	public static function override(): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true], 'id' => self::text(6, 'Override'),
			'description' => self::text(200, 'Description'), 'custom_options' => self::text(16384, 'Advanced')];
		foreach (self::BOOLEANS_OVERRIDE as $name) {
			$fields[$name] = ['type' => 'boolean', 'required' => true];
		}
		return $fields + [
			'common_name' => self::text(255, 'Common Name', true),
			'server_list' => ['type' => 'list', 'required' => true, 'maxItems' => 64, 'unique' => true, 'label' => 'Server List', 'items' => ['type' => 'string', 'maxBytes' => 6]],
			'override_options' => self::enum(OverrideEditor::RESET, 'Reset Server Options', false),
			'remove_options' => ['type' => 'list', 'required' => true, 'maxItems' => 13, 'unique' => true, 'label' => 'Remove Options',
				'items' => ['type' => 'enum', 'choices' => array_keys(OverrideEditor::REMOVE)]],
			'tunnel_network' => self::text(64, 'IPv4 Tunnel Network'), 'tunnel_networkv6' => self::text(64, 'IPv6 Tunnel Network'),
			'gateway' => self::text(45, 'IPv4 Gateway'), 'gateway6' => self::text(45, 'IPv6 Gateway'),
			'local_network' => self::text(1024, 'IPv4 Local Network/s'), 'local_networkv6' => self::text(1024, 'IPv6 Local Network/s'),
			'remote_network' => self::text(1024, 'IPv4 Remote Network/s'), 'remote_networkv6' => self::text(1024, 'IPv6 Remote Network/s'),
			'inactive_seconds' => self::text(9, 'Inactivity Timeout'), 'ping_seconds' => self::text(9, 'Ping Interval'),
			'ping_action' => self::enum(OverrideEditor::PING_ACTIONS, 'Ping Action', false), 'ping_action_seconds' => self::text(9, 'timeout seconds'),
		] + self::pushedValues();
	}

	/** The save of one editor: authorize, check, store, then reconcile the instance natively. */
	public static function save(ConfigurationStore $store, callable $authorize, Closure $build, ApiPermission $advanced, ?string $instance): array {
		try {
			return $store->editDocument(static function (DOMDocument $document) use ($authorize, $build, $advanced): array {
				$identity = $authorize($document);
				$may = $identity instanceof ApiIdentity && $identity->allows($advanced);
				return $build($document, new EditorOptions($document), $may);
			}, static function (DOMDocument $document, array $result) use ($instance, $store): array {
				return $result + ['service' => self::reconcile($store, $document, $result['instance'] ?? $instance)];
			});
		} catch (EditorErrors $errors) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', $errors->errors);
		} catch (DomainException $conflict) {
			throw new FormError(409, 'revision_conflict', $conflict->getMessage());
		}
	}

	/** Reconcile one instance (or only the override files) after a committed change; a failure is reported, not thrown. */
	public static function reconcile(ConfigurationStore $store, DOMDocument $document, ?string $instance): array {
		if (PHP_OS !== 'FreeBSD' || !is_executable(InstanceSupervisor::BINARY)) {
			return ['state' => 'saved', 'detail' => 'Saved. The OpenVPN package is not installed, so nothing was started.'];
		}
		try {
			$report = OpenVpnService::forStore($store)->apply($document, $instance ?? '-');
			return $instance === null ? ['state' => 'applied'] : ($report['instances'][$instance] ?? ['state' => 'applied']);
		} catch (Throwable $failure) {
			return ['state' => 'failed', 'error' => $failure instanceof RuntimeException ? $failure->getMessage() : 'The OpenVPN instance could not be reconciled.'];
		}
	}

	/** A new OpenVPN static key from the installed binary. */
	public static function keygen(): Closure {
		return static function (): string {
			if (!is_executable(InstanceSupervisor::BINARY)) {
				throw new FormError(503, 'service_unavailable', 'Generating a key needs the OpenVPN package.');
			}
			$key = CommandOutput::read([InstanceSupervisor::BINARY, '--genkey', 'secret', '/dev/stdout'], 8192)->stdout;
			if (!str_contains($key, '-----BEGIN OpenVPN Static key V1-----')) {
				throw new FormError(503, 'service_unavailable', 'OpenVPN could not generate a key.');
			}
			return $key;
		};
	}

	/** @return list<string> host and network alias names a network field may name */
	public static function aliasNames(DOMDocument $document): array {
		try {
			return array_column(\FreeSense\Firewall\Aliases\AliasCatalog::Addresses->draft($document)['aliases'], 'name');
		} catch (\InvalidArgumentException | DomainException | RuntimeException) {
			return [];
		}
	}

	/** @return array<string,array<string,mixed>> */
	private static function common(array $booleans): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true], 'vpnid' => self::text(5, 'Instance'),
			'description' => self::text(200, 'Description'), 'custom_options' => self::text(16384, 'Custom options'),
			'create_gw' => self::enum(ServerEditor::CREATE_GW, 'Gateway creation', false),
			'verbosity_level' => self::enum(ServerEditor::VERBOSITY, 'Verbosity level', false),
			'sndrcvbuf' => self::enum(ServerEditor::BUFFERS, 'Send/receive buffer', false),
			'inactive_seconds' => self::text(9, 'Inactivity timeout'), 'ping_method' => self::enum(ServerEditor::PING_METHODS, 'Ping method', false),
			'keepalive_interval' => self::text(9, 'Interval'), 'keepalive_timeout' => self::text(9, 'Timeout'), 'ping_seconds' => self::text(9, 'Ping'),
			'ping_action' => self::enum(FieldRules::PING_ACTIONS, 'Ping restart or exit', false), 'ping_action_seconds' => self::text(9, 'Ping restart or exit seconds')];
		foreach ($booleans as $name) {
			$fields[$name] = ['type' => 'boolean', 'required' => true];
		}
		return $fields;
	}

	/** @return array<string,array<string,mixed>> */
	private static function pushed(): array {
		return self::pushedValues();
	}

	/** @return array<string,array<string,mixed>> */
	private static function pushedValues(): array {
		$fields = ['dns_domain' => self::text(253, 'DNS default domain'), 'netbios_ntype' => self::enum(FieldRules::NETBIOS_TYPES, 'Node type', false),
			'netbios_scope' => self::text(253, 'Scope ID')];
		foreach (['dns_server1', 'dns_server2', 'dns_server3', 'dns_server4', 'ntp_server1', 'ntp_server2', 'wins_server1', 'wins_server2', 'nbdd_server1', 'nbdd_server2'] as $name) {
			$fields[$name] = self::text(45, ucfirst(str_replace(['_server', '_'], [' server ', ' '], $name)));
		}
		return $fields;
	}

	/** Every editor control is always submitted (an empty text is a valid value), so the shared form shows no "Include" switches. */
	private static function text(int $bytes, string $label, bool $mandatory = false): array {
		return ['type' => 'string', 'maxBytes' => $bytes, 'required' => true, 'label' => $label] + ($mandatory ? ['minBytes' => 1] : []);
	}

	private static function secret(string $label): array {
		return ['type' => 'string', 'maxBytes' => 256, 'required' => false, 'label' => $label, 'sensitive' => true];
	}

	/** A choice; with $mandatory false the stored empty value of the pinned release is also accepted. */
	private static function enum(array $choices, string $label, bool $mandatory = true): array {
		$keys = array_map('strval', array_keys($choices));
		if (!$mandatory && !in_array('', $keys, true)) {
			array_unshift($keys, '');
		}
		return ['type' => 'enum', 'choices' => $keys, 'required' => true, 'label' => $label];
	}
}
