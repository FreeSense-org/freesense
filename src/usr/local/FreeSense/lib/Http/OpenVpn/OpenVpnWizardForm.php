<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Accounts\AuthServerForm;
use FreeSense\Http\Certificates\CertificateCommand;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Certificates\KeySpec;
use FreeSense\Vpn\OpenVpn\ServerWizard;

/** VPN > OpenVPN > Wizards: set up a remote access server, with its certificates and firewall rules, in one run. */
enum OpenVpnWizardForm: string implements SystemCommand {
	case Run = 'runOpenVpnWizard';

	public const string PAGE = '/vpn/openvpn/wizards';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array AUTH_TYPES = ['local' => 'Local User Access', 'ldap' => 'LDAP', 'radius' => 'RADIUS'];
	public const array CHOICES = ['existing' => 'Choose an existing one', 'new' => 'Create a new one'];

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditOpenVpnWizard;
	}

	public function schema(?DOMDocument $document = null): array {
		$string = static fn(int $bytes, string $label): array => ['type' => 'string', 'maxBytes' => $bytes, 'required' => false, 'label' => $label];
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => false, 'label' => $label];
		$choice = static fn(array $choices, string $label, bool $required = false): array => ['type' => 'enum', 'choices' => array_map('strval', $choices),
			'required' => $required, 'label' => $label];
		$days = static fn(string $label): array => ['type' => 'integer', 'min' => 1, 'max' => 3650, 'required' => false, 'label' => $label];
		$fields = ['revision' => ['type' => 'revision', 'required' => true], 'authtype' => $choice(array_keys(self::AUTH_TYPES), 'Type of Server', true),
			'authserver' => $string(128, 'Authentication server'), 'authserver_choice' => $choice(array_keys(self::CHOICES), 'Authentication server'),
			'authserver_name' => $string(64, 'Descriptive name'), 'ca_choice' => $choice(array_keys(self::CHOICES), 'Certificate Authority', true),
			'caref' => $string(32, 'Certificate Authority'), 'cert_choice' => $choice(array_keys(self::CHOICES), 'Server Certificate', true),
			'certref' => $string(32, 'Certificate')];
		foreach (['ca_' => 'Authority', 'cert_' => 'Certificate'] as $prefix => $what) {
			$fields += [$prefix . 'descr' => $string(128, 'Descriptive name'), $prefix . 'keytype' => $choice(KeySpec::TYPES, 'Key type'),
				$prefix . 'keylen' => $choice(KeySpec::RSA_BITS, 'Key length'), $prefix . 'ecname' => $choice(KeySpec::CURVES, 'Elliptic Curve Name'),
				$prefix . 'digest_alg' => $choice(KeySpec::DIGESTS, 'Digest Algorithm'), $prefix . 'lifetime' => $days('Lifetime (days)')];
			foreach (['commonname' => ['Common Name', 64], 'country' => ['Country Code', 2], 'state' => ['State or Province', 128], 'city' => ['City', 128],
				'organization' => ['Organization', 64], 'organizationalunit' => ['Organizational Unit', 64]] as $name => [$label, $bytes]) {
				$fields[$prefix . 'dn_' . $name] = $string($bytes, $label);
			}
		}
		// A new LDAP or RADIUS server is checked by the rules of the Authentication Servers page.
		$servers = AuthServerForm::SaveLdap->schema()['fields'] + AuthServerForm::SaveRadius->schema()['fields'];
		foreach ([...ServerWizard::LDAP_FIELDS, ...ServerWizard::RADIUS_FIELDS] as $name) {
			$fields[$name] = ['required' => false] + $servers[$name];
			unset($fields[$name]['minBytes']);
		}
		$fields['ca_randomserial'] = $flag('Randomize Serial');
		foreach (array_intersect_key(OpenVpnFields::server(), array_flip(ServerWizard::SERVER_FIELDS)) as $name => $spec) {
			$fields[$name] = ['required' => false] + $spec;
			unset($fields[$name]['minBytes']);
		}
		$fields['rule_clients'] = $flag('Firewall Rule');
		$fields['rule_tunnel'] = $flag('OpenVPN rule');
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$identity = null;
		$remember = static function (DOMDocument $document) use ($authorize, &$identity): mixed {
			return $identity = $authorize($document);
		};
		return OpenVpnFields::save($store, $remember, static function (DOMDocument $document, $options, bool $advanced) use ($store, $values, &$identity): array {
			$wizard = new ServerWizard($store, OpenVpnFields::keygen(), CertificateCommand::standard(), time());
			$allows = static function (ApiPermission $permission, ?string $role = null) use ($identity): bool {
				if (!$identity instanceof ApiIdentity || !$identity->allows($permission)) return false;
				if ($role === null) return true;
				$roles = $identity->ruleRoles(true);
				return $roles === null || in_array($role, $roles, true);
			};
			return $wizard->run($document, $allows, $values, $advanced, OpenVpnFields::aliasNames($document));
		}, ApiPermission::OpenVpnServerAdvanced, null);
	}
}
