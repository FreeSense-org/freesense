<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\DynamicDns;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\DynamicDns\BackgroundUpdate;
use FreeSense\DynamicDns\DynamicDnsClients;
use FreeSense\DynamicDns\ProviderCatalog;
use FreeSense\DynamicDns\Proxy;
use FreeSense\DynamicDns\RecordRules;
use FreeSense\DynamicDns\UpdateState;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/**
 * Services > Dynamic DNS > Dynamic DNS Clients: add, change, copy, delete, enable or disable a client and force an update.
 * The password is write-only: blank keeps the saved one. A saved, enabled client is updated at once in the background.
 */
enum DynamicDnsForm: string implements SystemCommand {
	case Save = 'saveDynamicDnsClient';
	case Remove = 'removeDynamicDnsClient';
	case Toggle = 'toggleDynamicDnsClient';
	case Update = 'forceDynamicDnsUpdate';

	public const string PAGE = '/services/dynamic-dns';

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this) {
			self::Save => '', self::Remove => '/remove', self::Toggle => '/toggle', self::Update => '/update',
		};
	}

	public function permission(): ApiPermission {
		// As 1.2: the client editor has its own privilege; delete, enable and disable belong to the list.
		return $this === self::Save || $this === self::Update ? ApiPermission::EditDynamicDns : ApiPermission::ManageDynamicDns;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['type' => 'revision', 'required' => true];
		if ($this !== self::Save) {
			return ClientFields::schema($this->path(), ['revision' => $revision, 'id' => ClientFields::position('Client', true)]);
		}
		$interfaces = [];
		$proxy = false;
		if ($document !== null) {
			try {
				$interfaces = RecordRules::interfaces($document);
				$proxy = Proxy::configured($document) !== null;
			} catch (InvalidArgumentException) {
				$interfaces = [];
			}
		}
		$types = ProviderCatalog::labels();
		$fields = [
			'revision' => $revision,
			'id' => ClientFields::position('Client', false),
			'copy' => ClientFields::position('Copy of', false),
			'force' => ClientFields::flag('Save & Force Update'),
			'disable' => ClientFields::flag('Disable'),
			'type' => ClientFields::choice('Service Type', $types),
			'interface' => ClientFields::choice('Interface to monitor', $interfaces),
			'requestif' => ClientFields::choice('Interface to send update from', $interfaces),
			'check_ip_mode' => ClientFields::choice('Check IP Mode', DynamicDnsClients::CHECK_IP_MODES),
			'host' => ClientFields::text('Hostname', 253),
			'domainname' => ClientFields::text('Domain name', 253),
			'mx' => ClientFields::text('MX', 253),
			'wildcard' => ClientFields::flag('Wildcards'),
			'proxied' => ClientFields::flag('Cloudflare Proxy'),
			'username' => ClientFields::text('Username', 512),
			'passwordfld' => ClientFields::text('Password', 4096, true),
			'passwordfld_confirm' => ClientFields::text('Confirm password', 4096, true),
			'verboselog' => ClientFields::flag('Verbose logging'),
			'curl_ipresolve_v4' => ClientFields::flag('Force IPv4 DNS Resolution'),
			'curl_ssl_verifypeer' => ClientFields::flag('Verify SSL/TLS Certificate Trust'),
			'zoneid' => ClientFields::text('Zone ID', 512),
			'updateurl' => ClientFields::text('Update URL', 2048),
			'resultmatch' => ClientFields::text('Result Match', 2048),
			'ttl' => ClientFields::text('TTL', 10),
			'maxcacheage' => ClientFields::text('Max Cache Age', 5),
			'descr' => ClientFields::text('Description'),
		];
		if ($proxy) $fields['curl_proxy'] = ClientFields::flag('Use Proxy');
		return ClientFields::schema($this->path(), $fields, ['type' => $types, 'interface' => $interfaces, 'requestif' => $interfaces,
			'check_ip_mode' => DynamicDnsClients::CHECK_IP_MODES]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?BackgroundUpdate $background = null): array {
		$background ??= new BackgroundUpdate();
		$state = new UpdateState($store->directory);
		$fields = $this->schema($store->document())['fields'];
		$start = static function (int $index, bool $force, string $done) use ($background): array {
			$started = $background->start(['client', (string)$index, ...($force ? ['force'] : [])]);
			return ['message' => $done . ' ' . ($started ? 'The update runs in the background.' : 'The update could not be started now.')];
		};
		return ClientFields::edit($store, $fields, $authorize, function (DOMDocument $document) use ($values, $state): array {
			if ($this === self::Remove) {
				$state->remove(DynamicDnsClients::remove($document, $values['revision'], $values['id'])->stateKey());
				return [null, false, 'Dynamic DNS client deleted.'];
			}
			if ($this === self::Toggle) {
				$enabled = DynamicDnsClients::toggle($document, $values['revision'], $values['id']);
				return [$enabled ? $values['id'] : null, false, $enabled ? 'Dynamic DNS client enabled.' : 'Dynamic DNS client disabled.'];
			}
			if ($this === self::Update) {
				RecordRules::requireRevision(DynamicDnsClients::list(), $document, $values['revision']);
				if (!DynamicDnsClients::find($document, $values['id'])->enabled()) {
					throw new InvalidArgumentException('Enable the client before forcing an update.');
				}
				return [$values['id'], true, 'Update requested.'];
			}
			$before = isset($values['id']) ? DynamicDnsClients::find($document, $values['id'])->interface() : null;
			$index = DynamicDnsClients::save($document, $values['revision'], $values['id'] ?? null, $values['copy'] ?? null, $values);
			// A new monitored interface may already be cached with the same address: send it, as 1.2.
			$force = $values['force'] || isset($values['copy']) || ($before !== null && $before !== $values['interface']);
			return [$values['disable'] ? null : $index, $force, 'Dynamic DNS client saved.'];
		}, static function (DOMDocument $document, array $result) use ($start): array {
			[$index, $force, $message] = $result;
			return $index === null ? ['message' => $message] : $start($index, $force, $message);
		});
	}
}
