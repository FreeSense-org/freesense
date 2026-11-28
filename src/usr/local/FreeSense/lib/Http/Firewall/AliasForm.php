<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AliasCatalog;
use InvalidArgumentException;

enum AliasForm: string implements SystemCommand {
	case Save = 'saveAddressAlias';
	case Remove = 'removeAddressAlias';
	case SavePorts = 'savePortAlias';
	case RemovePorts = 'removePortAlias';

	private function catalog(): AliasCatalog {
		return match ($this) {
			self::Save, self::Remove => AliasCatalog::Addresses,
			self::SavePorts, self::RemovePorts => AliasCatalog::Ports,
		};
	}

	private function saving(): bool {
		return $this === self::Save || $this === self::SavePorts;
	}

	public function path(): string {
		$base = '/api/v1/firewall/aliases' . ($this->catalog() === AliasCatalog::Ports ? '/ports' : '');
		return $this->saving() ? $base : $base . '/remove';
	}

	public function permission(): ApiPermission {
		return $this->saving() ? ApiPermission::EditAliases : ApiPermission::RemoveAlias;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'name' => ['type' => 'string', 'required' => true, 'format' => 'aliasName', 'maxBytes' => 31, 'label' => 'Alias name'],
		];
		if ($this->saving()) {
			$fields['members'] = ['type' => 'list', 'required' => true, 'label' => 'Members', 'unique' => true,
				'minItems' => 1, 'maxItems' => AddressAliases::MAX_MEMBERS,
				'items' => ['type' => 'string', 'format' => $this === self::SavePorts ? 'portAliasMember' : 'aliasMember',
					'maxBytes' => $this === self::SavePorts ? 65 : 254]];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if (!$this->saving()) {
			$schema['confirmation'] = 'Remove this saved alias?';
		} elseif ($document !== null) {
			$schema['currentRevision'] = $this->catalog()->draft($document)['revision'];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($values, $authorize): array {
				$authorize($document);
				$draft = $this->saving()
					? $this->catalog()->put($document, $values['revision'], $values['name'], $values['members'])
					: $this->catalog()->remove($document, $values['revision'], $values['name']);
				return ['revision' => $draft['revision']];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved aliases changed. Refresh before submitting again.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the alias.');
		}
	}
}
