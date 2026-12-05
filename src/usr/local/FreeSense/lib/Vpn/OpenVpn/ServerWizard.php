<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Http\Certificates\CertificateCommand;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * VPN > OpenVPN > Wizards: the setup of a remote access server in one step by step run (pinned openvpn_wizard.inc). One transaction
 * chooses or creates the authentication server (LDAP or RADIUS), the certificate authority and the server certificate, builds the server with the same checks as the Servers
 * tab (ServerEditor), and adds the two optional firewall rules. Each part needs the grant of the page that normally owns it, so the
 * wizard never lets an account do what its own pages would refuse. The caller commits and reconciles the instance.
 */
final readonly class ServerWizard {
	/** The server fields a wizard run sets; every other field keeps the default of a new server. */
	public const array SERVER_FIELDS = ['protocol', 'interface', 'local_port', 'description', 'tlsauth_enable', 'autotls_enable', 'dh_length', 'data_ciphers',
		'data_ciphers_fallback', 'digest', 'tunnel_network', 'gwredir', 'local_network', 'maxclients', 'connlimit', 'allow_compression', 'compression',
		'passtos', 'client2client', 'duplicate_cn', 'dynamic_ip', 'topology', 'dns_domain_enable', 'dns_domain', 'dns_server_enable', 'dns_server1',
		'dns_server2', 'dns_server3', 'dns_server4', 'ntp_server_enable', 'ntp_server1', 'ntp_server2', 'wins_server_enable', 'wins_server1', 'wins_server2',
		'netbios_enable', 'netbios_ntype', 'netbios_scope'];
	/** The fields of a new LDAP server the wizard asks for (the pinned step 3); the others keep the defaults of the Authentication Servers page. */
	public const array LDAP_FIELDS = ['ldap_host', 'ldap_port', 'ldap_urltype', 'ldap_caref', 'ldap_protver', 'ldap_timeout', 'ldap_scope', 'ldap_basedn',
		'ldapauthcontainers', 'ldap_extended_enabled', 'ldap_extended_query', 'ldap_binddn', 'ldap_bindpw', 'ldap_attr_user', 'ldap_attr_group',
		'ldap_attr_member', 'ldap_rfc2307', 'ldap_attr_groupobj', 'ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated'];
	/** The fields of a new RADIUS server (the pinned step 5). */
	public const array RADIUS_FIELDS = ['radius_host', 'radius_auth_port', 'radius_secret'];
	/** Defaults of the pinned wizard for what a new LDAP server leaves empty. */
	public const array LDAP_DEFAULTS = ['ldap_urltype' => 'Standard TCP', 'ldap_caref' => 'global', 'ldap_protver' => '3', 'ldap_timeout' => 25, 'ldap_scope' => 'subtree',
		'ldap_basedn' => '', 'ldap_extended_query' => '', 'ldap_binddn' => '', 'ldap_bindpw' => '', 'ldap_attr_user' => 'cn', 'ldap_attr_group' => 'cn',
		'ldap_attr_member' => 'member', 'ldap_attr_groupobj' => 'posixGroup'];
	public const int DESCRIPTION_BYTES = 30;
	public const string RULE_DESCRIPTION = 'OpenVPN %s wizard';

	/** @param Closure():string $keygen returns a new OpenVPN static key */
	public function __construct(private ConfigurationStore $store, private Closure $keygen, private CertificateCommand $pki, private int $now,
		private ?AuthServers $servers = null) {}

	/**
	 * @param callable(ApiPermission, string=):bool $allows whether the signed-in account holds a grant
	 * @param array<string,mixed> $values the validated wizard values
	 * @return array{vpnid:int,instance:string,caref:string,certref:string,rules:int,message:string}
	 */
	public function run(DOMDocument $document, callable $allows, array $values, bool $advanced, array $aliases): array {
		$section = new OpenVpnSection($document);
		$section->requireRevision((string)$values['revision']);
		$caref = $this->authority($document, $values, $allows);
		$certref = $this->certificate($document, $values, $caref, $allows);

		$authtype = (string)($values['authtype'] ?? 'local');
		$backend = $this->backend($document, $values, $allows);
		$form = ['mode' => $authtype === 'local' ? 'server_tls_user' : 'server_user', 'dev_mode' => 'tun', 'tls_type' => 'auth', 'caref' => $caref,
			'certref' => $certref, 'exit_notify' => '1', 'inactive_seconds' => '300', 'username_as_common_name' => true, 'remote_cert_tls' => true,
			'authmode' => [$backend]]
			+ array_intersect_key($values, array_flip(self::SERVER_FIELDS)) + ServerEditor::defaults($section);
		$description = (string)($form['description'] ?? '');
		if (strlen($description) > self::DESCRIPTION_BYTES) {
			throw new EditorErrors(['description' => 'Enter a description of at most ' . self::DESCRIPTION_BYTES . ' characters.']);
		}
		if (trim((string)($form['tunnel_network'] ?? '')) === '') {
			throw new EditorErrors(['tunnel_network' => 'A tunnel network must be specified.']);
		}
		$options = new EditorOptions($document);
		$record = (new ServerEditor($this->keygen))->record($document, $options, null, $form, $advanced, $aliases);
		$section->saveInstance('server', $record);

		$rules = $this->rules($document, $values, $record, $allows);
		return ['vpnid' => (int)$record['vpnid'], 'instance' => 'server' . $record['vpnid'], 'caref' => $caref, 'certref' => $certref, 'rules' => $rules,
			'message' => 'The OpenVPN server was set up.'];
	}

	/**
	 * The authentication backend: the local database, a chosen LDAP or RADIUS server, or a new one saved by the Authentication Servers
	 * rules (the pinned "Add new LDAP / RADIUS server" steps). @param callable(ApiPermission, string=):bool $allows
	 * @return string the name the server's `authmode` lists
	 */
	private function backend(DOMDocument $document, array $values, callable $allows): string {
		$type = (string)($values['authtype'] ?? 'local');
		if ($type === 'local') {
			return AuthServers::LOCAL;
		}
		$servers = $this->servers ?? new AuthServers(new ConfiguredCaRefids());
		if (($values['authserver_choice'] ?? 'existing') !== 'new') {
			$name = (string)($values['authserver'] ?? '');
			if ($servers->find($document, $name)?->type() !== $type) {
				throw new EditorErrors(['authserver' => 'Choose an authentication server or create a new one.']);
			}
			return $name;
		}
		if (!$allows(ApiPermission::EditAuthServers)) {
			throw new EditorErrors(['authserver_choice' => 'This account may not create authentication servers.']);
		}
		$name = (string)($values['authserver_name'] ?? '');
		$hostField = $type === 'ldap' ? 'ldap_host' : 'radius_host';
		if (trim((string)($values[$hostField] ?? '')) === '') {
			throw new EditorErrors([$hostField => 'Enter the host name or IP address of the server.']);
		}
		try {
			if ($type === 'ldap') {
				$fields = array_intersect_key($values, array_flip(self::LDAP_FIELDS)) + self::LDAP_DEFAULTS;
				$fields['ldap_port'] = (int)($fields['ldap_port'] ?? 0) > 0 ? (int)$fields['ldap_port'] : AuthServers::URL_TYPES[(string)$fields['ldap_urltype']] ?? 389;
				$fields += ['ldap_host' => '', 'ldapauthcontainers' => ''];
				$fields['ldap_anon'] = trim((string)$fields['ldap_binddn']) === '';
				foreach (['ldap_extended_enabled', 'ldap_rfc2307', 'ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated'] as $flag) {
					$fields[$flag] = (bool)($fields[$flag] ?? false);
				}
				$fields += ['ldap_rfc2307_userdn' => false, 'ldap_rfc2307_basedn_groups' => false, 'ldap_pam_groupdn' => '', 'ldap_tmpltype' => ''];
				$servers->saveLdap($document, $servers->revision($document), '', ['name' => $name] + $fields);
			} else {
				$fields = array_intersect_key($values, array_flip(self::RADIUS_FIELDS)) + ['radius_host' => '', 'radius_secret' => ''];
				$servers->saveRadius($document, $servers->revision($document), '', ['name' => $name] + $fields + ['radius_auth_port' => 1812,
					'radius_protocol' => 'MSCHAPv2', 'radius_srvcs' => 'auth', 'radius_acct_port' => 1813, 'radius_timeout' => 5, 'radius_nasip_attribute' => '',
					'disable_radius_msg_auth' => false]);
			}
		} catch (InvalidField $error) {
			throw new EditorErrors([$error->field === 'name' ? 'authserver_name' : $error->field => $error->getMessage()]);
		} catch (DomainException $error) {
			throw new EditorErrors(['authserver_name' => $error->getMessage()]);
		}
		return $name;
	}

	/** The authority to sign with: a chosen one, or a new one. @param callable(ApiPermission, string=):bool $allows */
	private function authority(DOMDocument $document, array $values, callable $allows): string {
		if (($values['ca_choice'] ?? 'existing') === 'existing') {
			$chosen = (string)($values['caref'] ?? '');
			if (!array_key_exists($chosen, (new EditorOptions($document))->authorities)) {
				throw new EditorErrors(['caref' => 'Choose a certificate authority.']);
			}
			return $chosen;
		}
		if (!$allows(ApiPermission::EditCertificateAuthorities)) {
			throw new EditorErrors(['ca_choice' => 'This account may not create certificate authorities.']);
		}
		try {
			$new = ['method' => 'internal', 'descr' => $values['ca_descr'] ?? '', 'lifetime' => $values['ca_lifetime'] ?? 3650,
				'randomserial' => (bool)($values['ca_randomserial'] ?? true)] + $this->prefixed($values, 'ca_');
			return $this->pki->authorities->create($document, $new, $this->now);
		} catch (InvalidField $error) {
			throw new EditorErrors([$this->wizardField($error->field, 'ca_') => $error->getMessage()]);
		} catch (InvalidArgumentException $error) {
			throw new EditorErrors(['ca_descr' => $error->getMessage()]);
		}
	}

	/** The server certificate: a chosen one, or a new one signed by the authority. @param callable(ApiPermission, string=):bool $allows */
	private function certificate(DOMDocument $document, array $values, string $caref, callable $allows): string {
		if (($values['cert_choice'] ?? 'existing') === 'existing') {
			$chosen = (string)($values['certref'] ?? '');
			if (!array_key_exists($chosen, (new EditorOptions($document))->certificates)) {
				throw new EditorErrors(['certref' => 'Choose a server certificate.']);
			}
			return $chosen;
		}
		if (!$allows(ApiPermission::EditCertificates)) {
			throw new EditorErrors(['cert_choice' => 'This account may not create certificates.']);
		}
		try {
			$new = ['method' => 'internal', 'descr' => $values['cert_descr'] ?? '', 'caref' => $caref, 'type' => 'server',
				'lifetime' => $values['cert_lifetime'] ?? 398] + $this->prefixed($values, 'cert_');
			return $this->pki->certificates->create($document, $new, $this->now);
		} catch (InvalidField $error) {
			throw new EditorErrors([$this->wizardField($error->field, 'cert_') => $error->getMessage()]);
		} catch (InvalidArgumentException $error) {
			throw new EditorErrors(['cert_descr' => $error->getMessage()]);
		}
	}

	/** The key and subject fields of one new certificate, without the wizard prefix. @return array<string,mixed> */
	private function prefixed(array $values, string $prefix): array {
		$fields = [];
		foreach (['keytype', 'keylen', 'ecname', 'digest_alg', 'dn_commonname', 'dn_country', 'dn_state', 'dn_city', 'dn_organization', 'dn_organizationalunit'] as $name) {
			if (array_key_exists($prefix . $name, $values)) {
				$fields[$name] = $values[$prefix . $name];
			}
		}
		if (($fields['dn_commonname'] ?? '') === '' && isset($values[$prefix . 'descr'])) {
			$fields['dn_commonname'] = $values[$prefix . 'descr'];
		}
		return $fields;
	}

	private function wizardField(string $field, string $prefix): string {
		return in_array($field, ['descr', 'lifetime', 'randomserial', 'caref'], true) || str_starts_with($field, 'dn_') || in_array($field, ['keytype', 'keylen', 'ecname', 'digest_alg'], true)
			? $prefix . $field : $field;
	}

	/**
	 * The firewall rules of the last step: clients may reach the server's port, and traffic may pass through the tunnel.
	 * @param array<string,string|bool|null> $server the stored server record
	 * @param callable(ApiPermission, string=):bool $allows
	 */
	private function rules(DOMDocument $document, array $values, array $server, callable $allows): int {
		$wantPort = (bool)($values['rule_clients'] ?? false);
		$wantTunnel = (bool)($values['rule_tunnel'] ?? false);
		if (!$wantPort && !$wantTunnel) {
			return 0;
		}
		foreach (['rule_clients' => [$wantPort, $server['interface']], 'rule_tunnel' => [$wantTunnel, 'openvpn']] as $field => [$requested, $role]) {
			if ($requested && !$allows(ApiPermission::EditRules, $role)) {
				throw new EditorErrors([$field => 'This account may not add firewall rules.']);
			}
		}
		$description = substr(sprintf(self::RULE_DESCRIPTION, (string)$server['description']), 0, 52);
		$added = [];
		if ($wantPort) {
			$role = (string)$server['interface'];
			$address = (string)$server['ipaddr'];
			if (!InterfaceBinding::validRole($role)) {
				throw new EditorErrors(['rule_clients' => 'A firewall rule needs a server bound to an assigned interface.']);
			}
			$protocol = strtolower(substr((string)$server['protocol'], 0, 3));
			$family = str_ends_with((string)$server['protocol'], '4') ? 'inet' : (str_ends_with((string)$server['protocol'], '6') ? 'inet6' : PolicyRule::DUAL);
			if ($address !== '') {
				$family = str_contains($address, ':') ? 'inet6' : 'inet';
			}
			$rule = ['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => $address !== '' ? $address : 'address:' . $role,
				'interface' => $role, 'protocol' => $protocol, 'destination_port' => (int)$server['local_port'], 'description' => $description];
			$added[] = $family === 'inet' ? $rule : $rule + ['family' => $family];
		}
		if ($wantTunnel) {
			$added[] = ['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any', 'interface' => 'openvpn', 'description' => $description];
		}
		try {
			StoredPolicy::editDocument($this->store, $document, static fn(array $saved): array => [...$saved, ...$added]);
		} catch (InvalidArgumentException $error) {
			throw new EditorErrors([$wantPort ? 'rule_clients' : 'rule_tunnel' => $error->getMessage()]);
		}
		return count($added);
	}
}
