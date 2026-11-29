<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\DynamicDns;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\DynamicDns\BackgroundUpdate;
use FreeSense\DynamicDns\RecordRules;
use FreeSense\DynamicDns\Rfc2136Clients;
use FreeSense\DynamicDns\UpdateState;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/** Services > Dynamic DNS > RFC 2136 Clients. The TSIG key is write-only: blank keeps the saved one. */
enum Rfc2136Form: string implements SystemCommand {
	case Save = 'saveRfc2136Client';
	case Remove = 'removeRfc2136Client';
	case Toggle = 'toggleRfc2136Client';
	case Update = 'forceRfc2136Update';

	public const string PAGE = '/services/dynamic-dns/rfc2136';

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this) {
			self::Save => '', self::Remove => '/remove', self::Toggle => '/toggle', self::Update => '/update',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::Save || $this === self::Update ? ApiPermission::EditRfc2136 : ApiPermission::ManageRfc2136;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['type' => 'revision', 'required' => true];
		if ($this !== self::Save) {
			return ClientFields::schema($this->path(), ['revision' => $revision, 'id' => ClientFields::position('Client', true)]);
		}
		$interfaces = $sources = [];
		if ($document !== null) {
			try {
				$interfaces = RecordRules::interfaces($document);
				$sources = Rfc2136Clients::updateSources($document);
			} catch (InvalidArgumentException) {
				$interfaces = $sources = [];
			}
		}
		return ClientFields::schema($this->path(), [
			'revision' => $revision,
			'id' => ClientFields::position('Client', false),
			'copy' => ClientFields::position('Copy of', false),
			'force' => ClientFields::flag('Save & Force Update'),
			'enable' => ClientFields::flag('Enable'),
			'interface' => ClientFields::choice('Interface', $interfaces),
			'host' => ClientFields::text('Hostname', 253),
			'zone' => ClientFields::text('Zone', 253),
			'ttl' => ClientFields::text('TTL (seconds)', 10),
			'keyname' => ClientFields::text('Key name', 253),
			'keyalgorithm' => ClientFields::choice('Key algorithm', Rfc2136Clients::ALGORITHMS),
			'keydata' => ClientFields::text('Key', 1024, true),
			'server' => ClientFields::text('Server', 260),
			'usetcp' => ClientFields::flag('Use TCP instead of UDP'),
			'usepublicip' => ClientFields::flag('Use public IP'),
			'updatesource' => $sources === [] ? ClientFields::text('Update Source', 64) : ClientFields::choice('Update Source', $sources),
			'updatesourcefamily' => ClientFields::choice('Update Source Family', Rfc2136Clients::SOURCE_FAMILIES),
			'recordtype' => ClientFields::choice('Record Type', Rfc2136Clients::RECORD_TYPES),
			'descr' => ClientFields::text('Description'),
		], ['interface' => $interfaces, 'keyalgorithm' => Rfc2136Clients::ALGORITHMS, 'updatesource' => $sources,
			'updatesourcefamily' => Rfc2136Clients::SOURCE_FAMILIES, 'recordtype' => Rfc2136Clients::RECORD_TYPES]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?BackgroundUpdate $background = null): array {
		$background ??= new BackgroundUpdate();
		$state = new UpdateState($store->directory);
		$fields = $this->schema($store->document())['fields'];
		return ClientFields::edit($store, $fields, $authorize, function (DOMDocument $document) use ($values, $state): array {
			if ($this === self::Remove) {
				$state->remove(Rfc2136Clients::remove($document, $values['revision'], $values['id'])->stateKey());
				return [null, false, 'RFC 2136 client deleted.'];
			}
			// As 1.2, enabling or disabling alone sends nothing.
			if ($this === self::Toggle) {
				$enabled = Rfc2136Clients::toggle($document, $values['revision'], $values['id']);
				return [null, false, $enabled ? 'RFC 2136 client enabled.' : 'RFC 2136 client disabled.'];
			}
			if ($this === self::Update) {
				RecordRules::requireRevision(Rfc2136Clients::list(), $document, $values['revision']);
				if (!Rfc2136Clients::find($document, $values['id'])->enabled()) {
					throw new InvalidArgumentException('Enable the client before forcing an update.');
				}
				return [$values['id'], true, 'Update requested.'];
			}
			$index = Rfc2136Clients::save($document, $values['revision'], $values['id'] ?? null, $values['copy'] ?? null, $values);
			return [$values['enable'] ? $index : null, $values['force'], 'RFC 2136 client saved.'];
		}, static function (DOMDocument $document, array $result) use ($background): array {
			[$index, $force, $message] = $result;
			if ($index === null) return ['message' => $message];
			$started = $background->start(['rfc2136', (string)$index, ...($force ? ['force'] : [])]);
			return ['message' => $message . ' ' . ($started ? 'The update runs in the background.' : 'The update could not be started now.')];
		});
	}
}
