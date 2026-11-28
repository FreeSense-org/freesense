<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\PppServer;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\PppServer\L2tpSettings;
use FreeSense\Vpn\PppServer\PppServers;
use InvalidArgumentException;

/** VPN > L2TP: Configuration (save, apply) and Users (add, edit, delete), as the pinned vpn_l2tp*.php pages. */
enum L2tpForm: string implements SystemCommand {
	case Save = 'saveL2tp';
	case Apply = 'applyL2tp';
	case CreateUser = 'createL2tpUser';
	case EditUser = 'editL2tpUser';
	case RemoveUser = 'removeL2tpUser';

	public const string PAGE = '/vpn/l2tp';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string USERS_PAGE = self::PAGE . '/users';
	public const string USERS_PATH = '/api/v1' . self::USERS_PAGE;

	public function path(): string {
		return match ($this) {
			self::Save => self::PATH, self::Apply => self::PATH . '/apply',
			self::CreateUser => self::USERS_PATH, self::EditUser => self::USERS_PATH . '/edit', self::RemoveUser => self::USERS_PATH . '/remove',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) { self::Save, self::Apply => ApiPermission::EditL2tp, default => ApiPermission::EditL2tpUser };
	}

	public static function settingsFields(): array {
		$text = static fn(string $label, int $max, string $format): array => ['type' => 'string', 'required' => true, 'maxBytes' => $max, 'format' => $format, 'label' => $label];
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		return [
			'enable' => $flag('Enable L2TP server'),
			'interface' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'label' => 'Interface'],
			'localip' => $text('Server address', 15, 'ipv4OrEmpty'),
			'remoteip' => $text('Remote address range', 15, 'ipv4OrEmpty'),
			'subnet' => ['type' => 'integer', 'required' => true, 'min' => 0, 'max' => 32, 'label' => 'Subnet mask'],
			'units' => ['type' => 'integer', 'required' => true, 'min' => 1, 'max' => 255, 'label' => 'Number of L2TP users'],
			'paporchap' => ['type' => 'enum', 'required' => true, 'choices' => array_keys(L2tpSettings::AUTH), 'label' => 'Authentication type'],
			'secret' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'Secret'],
			'clearSecret' => $flag('Remove the shared secret'),
			'dns1' => $text('Primary L2TP DNS server', 15, 'ipv4OrEmpty'), 'dns2' => $text('Secondary L2TP DNS server', 15, 'ipv4OrEmpty'),
			'radiusEnable' => $flag('Use a RADIUS server for authentication'), 'radiusAccounting' => $flag('Enable RADIUS accounting'),
			'radiusServer' => $text('RADIUS server', 15, 'ipv4OrEmpty'),
			'radiusSecret' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'RADIUS secret'],
			'radiusIssueIps' => $flag('Issue IP Addresses via RADIUS server'),
			'mtu' => $text('VPN MTU', 4, 'digitsOrEmpty'),
		];
	}

	public static function userFields(): array {
		return ['username' => ['type' => 'string', 'required' => true, 'maxBytes' => 64, 'label' => 'Username'],
			'password' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'Password'],
			'ip' => ['type' => 'string', 'required' => true, 'maxBytes' => 45, 'format' => 'ipOrEmpty', 'label' => 'IP Address']];
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::EditUser || $this === self::RemoveUser) {
			$fields['id'] = ['type' => 'string', 'required' => true, 'maxBytes' => 3, 'format' => 'digitsOrEmpty', 'label' => 'User'];
		}
		$fields += match ($this) { self::Save => self::settingsFields(), self::CreateUser, self::EditUser => self::userFields(), default => [] };
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Apply) {
			$schema['confirmation'] = 'Apply the saved L2TP and PPPoE server settings? Connected clients of a changed server are disconnected.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($this === self::Apply) {
				$store->withLockedDocument(static function (DOMDocument $doc) use ($values, $authorize): void {
					$authorize($doc);
					if (!hash_equals(L2tpSettings::revision($doc), $values['revision'])) {
						throw new DomainException('The L2TP settings changed. Refresh before applying.');
					}
				});
				return PppoeServerForm::applyServers($store, $authorize);
			}
			$op = $this;
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize, $op): array {
				$authorize($doc);
				$revision = $values['revision'];
				$id = $values['id'] ?? null;
				unset($values['revision'], $values['id']);
				return match ($op) {
					self::Save => L2tpSettings::save($doc, $revision, $values),
					self::RemoveUser => L2tpSettings::removeUser($doc, $revision, (string)$id),
					default => L2tpSettings::saveUser($doc, $revision, $id, $values),
				};
			});
		} catch (FormError $error) {
			throw $error;
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, self::settingsFields() + self::userFields() + ['id' => ['label' => 'User']], 'Check the L2TP settings.');
		}
	}

	public static function settings(DOMDocument $doc): ManagementResponse {
		$running = PHP_OS === 'FreeBSD' ? ((new PppServers())->status($doc)['l2tp'] ?? false) : false;
		return new ManagementResponse(200, ['data' => L2tpSettings::draft($doc) + ['running' => $running]]);
	}
}
