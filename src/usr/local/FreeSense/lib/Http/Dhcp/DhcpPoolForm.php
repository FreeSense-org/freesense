<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\ScopeOptions;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/** Services > DHCP Server, the additional address pools of one interface (pinned "Add Address Pool"). */
enum DhcpPoolForm: string implements SystemCommand {
	case Create = 'createDhcpPool';
	case Edit = 'editDhcpPool';
	case Remove = 'removeDhcpPool';

	public const string PATH = DhcpServerForm::API . '/pools';

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcp;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['interface' => DhcpServerForm::interfaceField($document), 'revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'integer', 'min' => 0, 'max' => ScopeSettings::MAX_POOLS - 1, 'required' => true, 'label' => 'Entry'];
		}
		if ($this !== self::Remove) {
			$host = ['type' => 'string', 'format' => 'ipv4Unicast', 'maxBytes' => 15, 'required' => true];
			$fields += ['from' => $host + ['label' => 'First pool address'], 'to' => $host + ['label' => 'Last pool address'],
				'description' => ['type' => 'string', 'maxBytes' => 255, 'required' => false, 'label' => 'Description']]
				+ ScopeOptions::schema(ScopeOptions::POOL);
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['denyUnknown' => DhcpServerForm::DENY_LABELS]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$may = DhcpServerForm::mayEditCustom($authorize($doc));
				return ScopeSettings::changePool($doc, $values['interface'], $values['revision'], $values['id'] ?? null,
					$this === self::Remove ? null : $values, $may);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the address pool.');
		}
	}
}
