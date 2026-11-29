<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\ScopeOptions;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerInterfaces;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Services > DHCP Server, the settings of one interface tab (pinned services_dhcp.php?if=). */
final readonly class DhcpServerForm implements SystemCommand {
	public const string PAGE = '/services/dhcp';
	public const string API = '/api/v1' . self::PAGE;
	public const string ROLE = '(lan|opt[1-9][0-9]{0,8})';
	public const array DENY_LABELS = ['disabled' => 'Allow all clients', 'enabled' => 'Allow known clients from any interface',
		'class' => 'Allow known clients from only this interface'];

	/** Whether the caller may change the root-equivalent custom Kea configuration. */
	public static function mayEditCustom(mixed $identity): bool {
		return $identity instanceof ApiIdentity && $identity->allows(ApiPermission::EditDhcpCustom);
	}

	public function path(): string {
		return self::API . '/interface';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcp;
	}

	/** The interface choice of a command: the served interfaces and those with saved settings (which can still be disabled). */
	public static function interfaceField(?DOMDocument $document): array {
		$roles = [];
		if ($document !== null) {
			try {
				$roles = array_values(array_unique([...array_keys(ServerInterfaces::offered($document)), ...array_keys(ScopeSettings::all($document))]));
			} catch (InvalidArgumentException) {
				// A document that does not read is refused by the command itself.
			}
		}
		return ($roles === [] ? ['type' => 'string', 'format' => 'internalRole', 'maxBytes' => 32] : ['type' => 'enum', 'choices' => $roles])
			+ ['required' => true, 'label' => 'Interface'];
	}

	public function schema(?DOMDocument $document = null): array {
		$host = ['type' => 'string', 'format' => 'ipv4Unicast', 'maxBytes' => 15];
		$lifetime = ['type' => 'integer', 'min' => 1, 'max' => 4294967295];
		$fields = [
			'interface' => self::interfaceField($document),
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable DHCP server on this interface'],
			'from' => $host + ['required' => false, 'label' => 'First pool address'],
			'to' => $host + ['required' => false, 'label' => 'Last pool address'],
			'routerMode' => ['type' => 'enum', 'required' => false, 'choices' => ['auto', 'none', 'explicit'], 'label' => 'Router option'],
			'gateway' => $host + ['required' => false, 'label' => 'Router IPv4 address'],
			'dns' => ['type' => 'list', 'required' => false, 'items' => $host, 'unique' => true, 'minItems' => 0, 'maxItems' => 4, 'label' => 'DNS servers'],
			'registrationDomain'=>['type'=>'string', 'format'=>'dnsDomain', 'maxBytes'=>253, 'required'=>false, 'label'=>'DNS registration domain'],
			'registrationPolicy'=>['type'=>'enum', 'choices'=>\FreeSense\Dns\DhcpRegistration::POLICIES, 'required'=>false, 'label'=>'Early DNS registration'],
			'defaultLease' => $lifetime + ['required' => false, 'label' => 'Default lease (seconds)'],
			'maxLease' => $lifetime + ['required' => false, 'label' => 'Maximum lease (seconds)'],
			'dnsRegistrationPolicy' => ['type' => 'enum', 'choices' => \FreeSense\Dns\DhcpRegistration::POLICIES, 'required' => false, 'label' => 'DNS Registration'],
		] + ScopeOptions::schema(ScopeOptions::SCOPE);
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['denyUnknown' => self::DENY_LABELS, 'dnsRegistrationPolicy' => ['default' => 'Track server', 'enable' => 'Enable', 'disable' => 'Disable']],
			'checks' => FormConditions::register(self::conditions(), $fields)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	private static function conditions(): array {
		$checks = [
			['kind' => 'ipOrdered', 'field' => 'to', 'other' => 'from'],
			['kind' => 'ordered', 'field' => 'maxLease', 'other' => 'defaultLease'],
			['kind' => 'requiredWhen', 'field' => 'gateway', 'other' => 'routerMode', 'equals' => 'explicit'],
		];
		foreach (['auto', 'none'] as $mode) {
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => 'gateway', 'other' => 'routerMode', 'equals' => $mode];
		}
		foreach (['from', 'to', 'routerMode', 'defaultLease', 'maxLease', 'gateway', 'dns', 'registrationDomain', 'registrationPolicy'] as $field) {
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => $field, 'other' => 'enabled', 'equals' => false];
			if (in_array($field, ['from', 'to', 'routerMode', 'defaultLease', 'maxLease'], true)) {
				$checks[] = ['kind' => 'requiredWhen', 'field' => $field, 'other' => 'enabled', 'equals' => true];
			}
		}
		return $checks;
	}

	/** The checks of one interface's editor: the common ones and its pool bounds, for the browser (the owner checks again). */
	public function checks(DOMDocument $document, string $role): array {
		$checks = self::conditions();
		$facts = ServerInterfaces::offered($document)[$role] ?? null;
		if ($facts !== null) {
			$checks[] = ['kind' => 'ipv4PoolOn', 'field' => 'to', 'other' => 'from', 'cidr' => $facts['cidr']];
		}
		return FormConditions::register($checks, $this->schema($document)['fields']);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize, $values): array {
				$may = self::mayEditCustom($authorize($doc));
				return ScopeSettings::replace($doc, $values['interface'], $values, $may);
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'DHCP settings changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'],
				$error instanceof InvalidField ? 'Check the DHCP settings.' : $error->getMessage());
		}
	}
}
