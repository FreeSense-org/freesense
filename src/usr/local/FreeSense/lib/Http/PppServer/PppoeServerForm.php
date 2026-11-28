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
use FreeSense\Vpn\PppServer\PppoeServers;
use FreeSense\Vpn\PppServer\PppServers;
use InvalidArgumentException;
use RuntimeException;

/** Services > PPPoE Server: add, edit and delete instances; Apply starts or stops the mpd5 servers to match. */
enum PppoeServerForm: string implements SystemCommand {
	case Create = 'createPppoeServer';
	case Edit = 'editPppoeServer';
	case Remove = 'removePppoeServer';
	case Apply = 'applyPppServers';

	public const string PAGE = '/services/pppoe-server';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string ID_PATTERN = '[1-9][0-9]{0,3}';

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Apply => '/apply' };
	}

	public function permission(): ApiPermission {
		return match ($this) { self::Create, self::Edit => ApiPermission::EditPppoeServer, default => ApiPermission::ManagePppoeServers };
	}

	public static function fields(?DOMDocument $doc = null): array {
		$text = static fn(string $label, int $max, string $format): array => ['type' => 'string', 'required' => true, 'maxBytes' => $max, 'format' => $format, 'label' => $label];
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		return [
			'enable' => $flag('Enable PPPoE Server'),
			// The page offers the assigned interfaces (editor data); the owner checks the choice under the writer lock.
			'interface' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'label' => 'Interface'],
			'units' => ['type' => 'integer', 'required' => true, 'min' => 1, 'max' => 255, 'label' => 'Total User Count'],
			'maxLogin' => ['type' => 'integer', 'required' => true, 'min' => 1, 'max' => 255, 'label' => 'User Max Logins'],
			'localip' => $text('Server Address', 15, 'ipv4OrEmpty'),
			'remoteip' => $text('Remote Address Range', 15, 'ipv4OrEmpty'),
			'subnet' => ['type' => 'integer', 'required' => true, 'min' => 0, 'max' => 32, 'label' => 'Subnet mask'],
			'paporchap' => ['type' => 'enum', 'required' => true, 'choices' => ['pap', 'chap'], 'label' => 'Authentication type'],
			'descr' => $text('Description', 128, 'printableLine'),
			'dns1' => $text('DNS Servers', 45, 'ipOrEmpty'), 'dns2' => $text('Second DNS server', 45, 'ipOrEmpty'),
			'radiusEnable' => $flag('Use RADIUS Authentication'), 'radiusAccounting' => $flag('Use RADIUS Accounting'),
			'radiusBackup' => $flag('Use a Backup RADIUS Authentication Server'),
			'radiusNasIp' => $text('NAS IP Address', 45, 'ipOrEmpty'), 'radiusAcctUpdate' => $text('RADIUS Accounting Update', 10, 'digitsOrEmpty'),
			'radiusIssueIps' => $flag('RADIUS Issued IP Addresses'),
			'radiusServer' => $text('Primary RADIUS Server', 15, 'ipv4OrEmpty'), 'radiusPort' => $text('Authentication port', 5, 'digitsOrEmpty'),
			'radiusAcctPort' => $text('Accounting port (optional)', 5, 'digitsOrEmpty'),
			'radiusSecret' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'Primary RADIUS Server Shared Secret'],
			'radiusServer2' => $text('Secondary RADIUS Server', 15, 'ipv4OrEmpty'), 'radiusPort2' => $text('Secondary authentication port', 5, 'digitsOrEmpty'),
			'radiusAcctPort2' => $text('Secondary accounting port (optional)', 5, 'digitsOrEmpty'),
			'radiusSecret2' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'Secondary RADIUS Server Shared Secret'],
			'users' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => PppoeServers::MAX_USERS, 'label' => 'User table',
				'items' => ['type' => 'record', 'fields' => [
					'username' => ['type' => 'string', 'required' => true, 'maxBytes' => 64, 'label' => 'Username'],
					'password' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'label' => 'Password'],
					'ip' => ['type' => 'string', 'required' => false, 'maxBytes' => 15, 'format' => 'ipv4OrEmpty', 'label' => 'IP Address']]]],
		];
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::Edit || $this === self::Remove) {
			$fields['id'] = ['type' => 'string', 'required' => true, 'maxBytes' => 4, 'format' => 'digitsOrEmpty', 'label' => 'PPPoE server'];
		}
		if ($this === self::Create || $this === self::Edit) {
			$fields += self::fields($document);
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Apply) {
			$schema['confirmation'] = 'Apply the saved PPPoE and L2TP server settings? Connected clients of a changed server are disconnected.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($this === self::Apply) {
				return self::applyServers($store, $authorize);
			}
			$remove = $this === self::Remove;
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize, $remove): array {
				$authorize($doc);
				$revision = $values['revision'];
				$id = $values['id'] ?? null;
				unset($values['revision'], $values['id']);
				return $remove ? PppoeServers::remove($doc, $revision, (string)$id) : PppoeServers::save($doc, $revision, $id, $values);
			});
		} catch (FormError $error) {
			throw $error;
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, self::fields() + ['id' => ['label' => 'PPPoE server']], 'Check the PPPoE server settings.');
		}
	}

	/** Shared by Services > PPPoE Server and VPN > L2TP: both servers are reconciled together, as the saved settings say. */
	public static function applyServers(ConfigurationStore $store, callable $authorize): array {
		return $store->withLockedDocument(static function (DOMDocument $doc) use ($authorize): array {
			$authorize($doc);
			if (PHP_OS !== 'FreeBSD') {
				throw new FormError(503, 'service_unavailable', 'The PPP servers require FreeBSD.');
			}
			try {
				$messages = (new PppServers())->apply($doc);
			} catch (RuntimeException $error) {
				throw new FormError(500, 'apply_failed', $error->getMessage());
			}
			return ['message' => $messages === [] ? 'No PPP server is configured.' : implode(' ', $messages)];
		});
	}

	public static function listing(DOMDocument $doc): ManagementResponse {
		$running = PHP_OS === 'FreeBSD' ? (new PppServers())->status($doc) : [];
		return new ManagementResponse(200, ['data' => PppoeServers::draft($doc) + ['running' => $running]]);
	}

	public static function editor(DOMDocument $doc, string $path): ManagementResponse {
		$row = null;
		if ($path !== self::PATH . '/edit') {
			$row = PppoeServers::find($doc, basename($path));
			if ($row === null) {
				return ManagementResponse::error(404, 'not_found', 'The selected PPPoE server is unavailable.');
			}
		}
		return new ManagementResponse(200, ['data' => ['revision' => PppoeServers::revision($doc), 'row' => $row, 'interfaces' => PppoeServers::interfaces($doc)]]);
	}
}
