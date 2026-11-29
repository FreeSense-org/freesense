<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Dhcp6Fields;
use FreeSense\Dhcp\Dhcp6Interfaces;
use FreeSense\Dhcp\Dhcp6Server;
use FreeSense\Dhcp\Dhcp6Service;
use FreeSense\Dhcp\Dhcp6Settings;
use FreeSense\Dhcp\Dhcp6StaticMapping;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * Services > DHCPv6 Server: the settings of one interface, its additional pools and static mappings, and Apply. Empty text is a
 * valid "not set" for most pinned fields, so text fields carry no client format; Dhcp6Fields validates them and names the field.
 */
enum Dhcp6Form: string implements SystemCommand {
	case SaveInterface = 'saveDhcp6Interface';
	case CreatePool = 'createDhcp6Pool';
	case EditPool = 'editDhcp6Pool';
	case RemovePool = 'removeDhcp6Pool';
	case CreateMapping = 'createDhcp6Mapping';
	case EditMapping = 'editDhcp6Mapping';
	case RemoveMapping = 'removeDhcp6Mapping';
	case Apply = 'applyDhcp6';

	public const string PAGE = '/services/dhcpv6';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::SaveInterface => '/interface', self::CreatePool => '/pools', self::EditPool => '/pools/edit', self::RemovePool => '/pools/remove',
			self::CreateMapping => '/mappings', self::EditMapping => '/mappings/edit', self::RemoveMapping => '/mappings/remove', self::Apply => '/apply',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::CreateMapping, self::EditMapping => ApiPermission::EditDhcp6Mapping,
			default => ApiPermission::EditDhcp6,
		};
	}

	private static function text(string $label, int $max = 255): array {
		return ['type' => 'string', 'required' => true, 'maxBytes' => $max, 'label' => $label];
	}

	private static function servers(string $label): array {
		return ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => Dhcp6Fields::MAX_SERVERS, 'unique' => true, 'label' => $label,
			'items' => ['type' => 'string', 'format' => 'ipv6', 'maxBytes' => 45]];
	}

	public function schema(?DOMDocument $document = null): array {
		$roles = $document === null ? null : array_keys(Dhcp6Interfaces::offered($document));
		$fields = $this === self::Apply ? [] : [
			'interface' => $roles === null || $roles === [] ? ['type' => 'string', 'format' => 'internalRole', 'maxBytes' => 32, 'required' => true, 'label' => 'Interface']
				: ['type' => 'enum', 'choices' => $roles, 'required' => true, 'label' => 'Interface'],
			'revision' => ['type' => 'revision', 'required' => true],
		];
		if (in_array($this, [self::EditPool, self::RemovePool, self::EditMapping, self::RemoveMapping], true)) {
			$fields['id'] = ['type' => 'integer', 'min' => 0, 'max' => Dhcp6StaticMapping::MAX_ROWS, 'required' => true, 'label' => 'Entry'];
		}
		$pool = [
			'rangeFrom' => self::text('Range from', 45), 'rangeTo' => self::text('Range to', 45),
			'denyUnknown' => ['type' => 'enum', 'choices' => Dhcp6Fields::DENY, 'required' => true, 'label' => 'Deny Unknown Clients'],
			'domain' => self::text('Domain Name', 253), 'domainSearchList' => self::text('Domain Search List', 1024),
			'ntp' => self::servers('NTP Servers'),
			'netboot' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable Network Booting'],
			'bootfileUrl' => self::text('Bootfile URL', 512),
			'customKeaConfig' => self::text('JSON Configuration', Dhcp6Fields::MAX_CUSTOM),
		];
		$fields += match ($this) {
			self::SaveInterface => [
				'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable DHCPv6 server on this interface'],
				'denyUnknown' => $pool['denyUnknown'],
				'dnsRegistration' => ['type' => 'enum', 'choices' => Dhcp6Fields::POLICIES, 'required' => true, 'label' => 'DNS Registration'],
				'earlyDnsRegistration' => ['type' => 'enum', 'choices' => Dhcp6Fields::POLICIES, 'required' => true, 'label' => 'Early DNS Registration'],
			] + $pool + [
				'pdPrefix' => self::text('Delegated Prefix', 45),
				'pdPrefixLength' => self::text('Delegated Prefix Length', 3), 'pdDelegatedLength' => self::text('Delegated Length', 3),
				'dnsEnabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Provide DNS servers to DHCPv6 clients'],
				'dns' => self::servers('DNS Servers'),
				'defaultLease' => self::text('Default Lease Time', 10), 'maxLease' => self::text('Maximum Lease Time', 10),
			],
			self::CreatePool, self::EditPool => $pool + ['dns' => self::servers('DNS Servers'), 'description' => self::text('Description')],
			self::CreateMapping, self::EditMapping => array_map(static fn(array $spec): array => ['type' => 'string', 'required' => true,
				'maxBytes' => $spec['maxBytes'], 'label' => $spec['label']], Dhcp6StaticMapping::FIELDS) + [
				'earlyDnsRegistration' => ['type' => 'enum', 'choices' => Dhcp6Fields::POLICIES, 'required' => true, 'label' => 'Early DNS Registration'],
				'customKeaConfig' => self::text('JSON Configuration', Dhcp6Fields::MAX_CUSTOM),
			],
			default => [],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['denyUnknown' => ['disabled' => 'Allow all clients', 'enabled' => 'Allow known clients from any interface',
				'class' => 'Allow known clients from only this interface'],
				'dnsRegistration' => ['default' => 'Track server', 'enable' => 'Enable', 'disable' => 'Disable'],
				'earlyDnsRegistration' => ['default' => 'Track server', 'enable' => 'Enable', 'disable' => 'Disable']]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** Convert the integer-like text fields once, at the entry point. */
	private static function decode(array $values): array {
		foreach (['pdPrefixLength', 'pdDelegatedLength', 'defaultLease', 'maxLease'] as $name) {
			if (!array_key_exists($name, $values)) {
				continue;
			}
			if ($values[$name] === '') {
				$values[$name] = null;
			} elseif (preg_match('/\A[1-9][0-9]{0,9}\z/', $values[$name])) {
				$values[$name] = (int)$values[$name];
			} else {
				throw new InvalidField($name, 'Enter a whole number.');
			}
		}
		return $values;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($this === self::Apply) {
				return self::apply($store, $authorize);
			}
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$may = DhcpServerForm::mayEditCustom($authorize($doc));
				$before = self::customTexts($doc);
				$values = self::decode($values);
				$role = $values['interface'];
				$id = $values['id'] ?? null;
				$result = match ($this) {
					self::SaveInterface => Dhcp6Settings::saveInterface($doc, $role, $values['revision'], $values),
					self::CreatePool, self::EditPool => Dhcp6Settings::changePool($doc, $role, $values['revision'], $id, $values),
					self::RemovePool => Dhcp6Settings::changePool($doc, $role, $values['revision'], $id, null),
					self::CreateMapping, self::EditMapping => Dhcp6Settings::changeMapping($doc, $role, $values['revision'], $id, $values),
					self::RemoveMapping => Dhcp6Settings::changeMapping($doc, $role, $values['revision'], $id, null),
				};
				// Removing an entry may drop its configuration; adding or changing one needs the privilege.
				if (!$may && array_diff(self::customTexts($doc), $before) !== []) {
					throw new InvalidField('customKeaConfig', 'Changing the custom Kea configuration requires the DHCP custom configuration privilege.');
				}
				return $result;
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the DHCPv6 settings.');
		}
	}

	/** @return list<string> every stored custom configuration of the DHCPv6 interfaces, with its place */
	private static function customTexts(DOMDocument $doc): array {
		$result = [];
		foreach ((new \DOMXPath($doc))->query('/freesense/dhcpdv6//custom_kea_config') as $node) {
			if (trim($node->textContent) !== '') {
				$result[] = $node->parentNode->nodeName . ':' . trim($node->textContent);
			}
		}
		return $result;
	}

	/** Start, reconcile or stop the server for the saved settings (the pinned Apply Changes). */
	private static function apply(ConfigurationStore $store, callable $authorize): array {
		$doc = $store->document();
		$authorize($doc);
		$directory = getenv('FREESENSE_KEA6_DIR') ?: '/var/db/freesense-kea6';
		$state = new PrivateServiceState($directory);
		try {
			return $state->exclusive(static function () use ($state, $doc): array {
				$service = new Dhcp6Service($state);
				$snapshot = (new SnapshotCollector())->collect();
				$prefixes = $waiting = [];
				foreach (Dhcp6Settings::enabledRoles($doc) as $role) {
					$prefix = Dhcp6Interfaces::live($doc, $snapshot, $role);
					if ($prefix === null) {
						$waiting[] = $role;
					} else {
						$prefixes[$role] = $prefix;
					}
				}
				$server = Dhcp6Server::fromDocument($doc, $prefixes);
				if ($server === null) {
					$service->stop();
					return ['state' => 'stopped', 'waiting' => $waiting, 'message' => 'The DHCPv6 server is stopped.'];
				}
				$service->apply($server);
				return ['state' => 'running', 'waiting' => $waiting, 'message' => $waiting === [] ? 'The changes have been applied successfully.'
					: 'Applied. Interfaces without a usable IPv6 prefix yet: ' . implode(', ', $waiting) . '.'];
			});
		} catch (RuntimeException $error) {
			throw new FormError(503, 'dhcp6_apply_failed', $error->getMessage());
		}
	}
}
