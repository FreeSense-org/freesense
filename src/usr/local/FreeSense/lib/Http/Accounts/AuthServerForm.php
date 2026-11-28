<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthCache;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\ShellAuthPlan;
use FreeSense\Auth\Servers\ShellAuthService;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Validation\InvalidField;

/**
 * System > User Manager > Authentication Servers writes: save an LDAP or a RADIUS server, delete one, and test one with the values
 * on the form (before saving). A blank bind password or shared secret keeps the stored one; no response carries a secret.
 */
enum AuthServerForm: string implements SystemCommand {
	case SaveLdap = 'saveLdapAuthServer';
	case SaveRadius = 'saveRadiusAuthServer';
	case Delete = 'deleteAuthServer';
	case TestLdap = 'testLdapAuthServer';
	case TestRadius = 'testRadiusAuthServer';

	public const string PAGE = '/system/user-manager/authservers';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::SaveLdap => '/ldap', self::SaveRadius => '/radius', self::Delete => '/delete', self::TestLdap => '/test-ldap', self::TestRadius => '/test-radius',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAuthServers;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$line = static fn(string $label, int $max, int $min = 0): array =>
			['type' => 'string', 'required' => true, 'label' => $label, 'minBytes' => $min, 'maxBytes' => $max, 'format' => 'printableLine'];
		$number = static fn(string $label, int $min, int $max): array => ['type' => 'integer', 'required' => true, 'label' => $label, 'min' => $min, 'max' => $max];
		$choice = static fn(string $label, array $choices): array => ['type' => 'enum', 'required' => true, 'label' => $label, 'choices' => array_values(array_map('strval', $choices))];
		$secret = static fn(string $label): array => ['type' => 'string', 'required' => true, 'label' => $label, 'minBytes' => 0, 'maxBytes' => 256, 'sensitive' => true];
		$host = static fn(string $label): array => ['type' => 'string', 'required' => true, 'label' => $label, 'minBytes' => 1, 'maxBytes' => 253, 'format' => 'networkHost'];
		$identity = ['id' => ['type' => 'string', 'required' => true, 'label' => 'Server', 'minBytes' => 0, 'maxBytes' => 14], 'name' => $line('Descriptive name', 64, 1)];
		$ldap = $identity + [
			'ldap_host' => $host('Hostname or IP address'), 'ldap_port' => $number('Port value', 1, 65535),
			'ldap_urltype' => $choice('Transport', array_keys(AuthServers::URL_TYPES)),
			'ldap_caref' => ['type' => 'string', 'required' => true, 'label' => 'Peer Certificate Authority', 'minBytes' => 0, 'maxBytes' => 32],
			'ldap_protver' => $choice('Protocol version', AuthServers::PROTOCOL_VERSIONS), 'ldap_timeout' => $number('Server Timeout', 1, 60),
			'ldap_scope' => $choice('Level', AuthServers::SCOPES), 'ldap_basedn' => $line('Base DN', 512),
			'ldapauthcontainers' => $line('Authentication containers', 2048, 1),
			'ldap_extended_enabled' => $flag('Extended query'), 'ldap_extended_query' => $line('Query', 1024),
			'ldap_anon' => $flag('Bind anonymous'), 'ldap_binddn' => $line('User DN', 512), 'ldap_bindpw' => $secret('Password'),
			'ldap_tmpltype' => $choice('Initial Template', ['', ...array_keys(AuthServers::TEMPLATES)]),
			'ldap_attr_user' => $line('User naming attribute', 64, 1), 'ldap_attr_group' => $line('Group naming attribute', 64, 1),
			'ldap_attr_member' => $line('Group member attribute', 64, 1),
			'ldap_rfc2307' => $flag('RFC 2307 Groups'), 'ldap_rfc2307_userdn' => $flag('RFC 2307 user DN'),
			'ldap_rfc2307_basedn_groups' => $flag('RFC 2307 group Base DN'), 'ldap_attr_groupobj' => $line('Group Object Class', 64),
			'ldap_pam_groupdn' => $line('Shell Authentication Group DN', 512),
			'ldap_utf8' => $flag('UTF8 Encode'), 'ldap_nostrip_at' => $flag('Username Alterations'),
			'ldap_allow_unauthenticated' => $flag('Allow unauthenticated bind'),
		];
		$radius = $identity + [
			'radius_protocol' => $choice('Protocol', AuthServers::RADIUS_PROTOCOLS), 'radius_host' => $host('Hostname or IP address'),
			'radius_secret' => $secret('Shared Secret'), 'disable_radius_msg_auth' => $flag('Disable Message Authenticator'),
			'radius_srvcs' => $choice('Services offered', AuthServers::RADIUS_SERVICES),
			'radius_auth_port' => $number('Authentication port', 1, 65535), 'radius_acct_port' => $number('Accounting port', 1, 65535),
			'radius_timeout' => $number('Authentication Timeout', 1, 60),
			'radius_nasip_attribute' => ['type' => 'string', 'required' => true, 'label' => 'RADIUS NAS IP Attribute', 'minBytes' => 0, 'maxBytes' => 45, 'format' => 'printableLine'],
		];
		$testUser = static fn(bool $required): array => [
			'test_username' => ['type' => 'string', 'required' => true, 'label' => 'Test user name', 'minBytes' => $required ? 1 : 0, 'maxBytes' => 253, 'format' => 'printableLine'],
			'test_password' => ['type' => 'string', 'required' => true, 'label' => 'Test password', 'minBytes' => 0, 'maxBytes' => 1024, 'sensitive' => true]];
		$revision = ['revision' => ['type' => 'revision', 'required' => true]];
		$fields = match ($this) {
			self::SaveLdap => $revision + $ldap,
			self::SaveRadius => $revision + $radius,
			self::Delete => $revision + ['id' => $identity['id']],
			self::TestLdap => $ldap + $testUser(false),
			self::TestRadius => $radius + $testUser(true),
		};
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		if ($this === self::Delete) $schema['confirmation'] = 'Delete this authentication server?';
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?AuthServers $servers = null,
		?ExternalAuthenticator $external = null, ?ShellAuthService $shell = null): array {
		$servers ??= new AuthServers(new ConfiguredCaRefids());
		try {
			return match ($this) {
				self::TestLdap, self::TestRadius => $this->test($store, $values, $authorize, $servers, $external ?? ExternalAuthenticator::standard()),
				default => $this->save($store, $values, $authorize, $servers, $shell),
			};
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}

	private function save(ConfigurationStore $store, array $values, callable $authorize, AuthServers $servers, ?ShellAuthService $shell): array {
		$result = $store->editDocument(function (DOMDocument $document) use ($authorize, $values, $servers): array {
			$authorize($document);
			$fields = $values;
			unset($fields['revision']);
			switch ($this) {
				case self::SaveLdap:
					$id = $servers->saveLdap($document, $values['revision'], $values['id'], $fields);
					return ['id' => $id, 'name' => $values['name'], 'message' => 'The authentication server was saved.'];
				case self::SaveRadius:
					$id = $servers->saveRadius($document, $values['revision'], $values['id'], $fields);
					return ['id' => $id, 'name' => $values['name'], 'message' => 'The authentication server was saved.'];
				default:
					$name = $servers->findByRefid($document, $values['id'])?->name() ?? '';
					$servers->delete($document, $values['revision'], $values['id']);
					return ['id' => $values['id'], 'name' => $name, 'message' => 'The authentication server was deleted.'];
			}
		});
		// Auth Refresh Time: answers of the changed or deleted server are not reused.
		try {
			(new ExternalAuthCache($store->directory))->forgetServer((string)$result['id']);
		} catch (\RuntimeException) {
		}
		$document = $store->document();
		$result['revision'] = $servers->revision($document);
		$settings = WebGuiAuthSettings::read($document);
		if ($this !== self::Delete && $settings->shellAuth && $settings->authmode === $result['name']) {
			$result['shellApplied'] = ($shell ?? new ShellAuthService())->tryApply(ShellAuthPlan::forDocument($document, true, $servers->find($document, $result['name'])));
		}
		return $result;
	}

	private function test(ConfigurationStore $store, array $values, callable $authorize, AuthServers $servers, ExternalAuthenticator $external): array {
		$document = $store->document();
		$authorize($document);
		$existing = $values['id'] === '' ? null : $servers->findByRefid($document, $values['id']);
		if ($values['id'] !== '' && $existing === null) throw new DomainException('That authentication server no longer exists.');
		$ldap = $this === self::TestLdap;
		$stored = $ldap ? $servers->ldapValues($document, $values, $existing) : $servers->radiusValues($values, $existing);
		$record = array_filter($stored, static fn(string $text): bool => $text !== '')
			+ ['refid' => 'test', 'name' => (string)$values['name'], 'type' => $ldap ? 'ldap' : 'radius', 'host' => ''];
		if ($ldap) {
			foreach (['ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated', 'ldap_rfc2307', 'ldap_rfc2307_userdn', 'ldap_rfc2307_basedn_groups'] as $flag) {
				if ($values[$flag] === true) $record[$flag] = '';
			}
		} elseif ($values['disable_radius_msg_auth'] === true) {
			$record['disable_radius_msg_auth'] = '';
		}
		$report = $external->test($document, new AuthServer($record), (string)$values['test_username'], (string)$values['test_password']);
		return $report + ['ok' => !in_array(false, array_column($report['steps'], 'ok'), true)];
	}
}
