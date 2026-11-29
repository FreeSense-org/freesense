<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\DynamicDns;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\DynamicDns\CheckIpServices;
use FreeSense\DynamicDns\Proxy;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/** Services > Dynamic DNS > Check IP Services. The factory default (no `id`) can only be enabled or disabled. */
enum CheckIpForm: string implements SystemCommand {
	case Save = 'saveCheckIpService';
	case Remove = 'removeCheckIpService';
	case Toggle = 'toggleCheckIpService';

	public const string PAGE = '/services/dynamic-dns/check-ip';

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this) { self::Save => '', self::Remove => '/remove', self::Toggle => '/toggle' };
	}

	public function permission(): ApiPermission {
		return $this === self::Save ? ApiPermission::EditCheckIp : ApiPermission::ManageCheckIp;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['type' => 'revision', 'required' => true];
		if ($this !== self::Save) {
			return ClientFields::schema($this->path(), ['revision' => $revision,
				'id' => ClientFields::position('Service', $this === self::Remove)]);
		}
		$fields = [
			'revision' => $revision,
			'id' => ClientFields::position('Service', false),
			'enable' => ClientFields::flag('Enable'),
			'name' => ClientFields::text('Name', 31),
			'url' => ClientFields::text('URL', 2048),
			'username' => ClientFields::text('User name'),
			'passwordfld' => ClientFields::text('Password', 4096, true),
			'passwordfld_confirm' => ClientFields::text('Confirm password', 4096, true),
			'verifysslpeer' => ClientFields::flag('Verify SSL/TLS Peer'),
			'descr' => ClientFields::text('Description'),
		];
		try {
			if ($document !== null && Proxy::configured($document) !== null) $fields['curl_proxy'] = ClientFields::flag('Use Proxy');
		} catch (InvalidArgumentException) {
			// The proxy choice is offered only when it can be read.
		}
		return ClientFields::schema($this->path(), $fields);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$fields = $this->schema($store->document())['fields'];
		return ClientFields::edit($store, $fields, $authorize, function (DOMDocument $document) use ($values): array {
			switch ($this) {
				case self::Remove:
					CheckIpServices::remove($document, $values['revision'], $values['id']);
					return ['message' => 'Check IP service deleted.'];
				case self::Toggle:
					$enabled = CheckIpServices::toggle($document, $values['revision'], $values['id'] ?? null);
					return ['message' => $enabled ? 'Check IP service enabled.' : 'Check IP service disabled.'];
				default:
					CheckIpServices::save($document, $values['revision'], $values['id'] ?? null, $values);
					return ['message' => 'Check IP service saved.'];
			}
		});
	}
}
