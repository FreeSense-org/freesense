<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Dhcp6Service;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/* Status > DHCPv6 Leases: delete one lease or delegated prefix from the running server (pinned "Delete lease"). */
enum Dhcp6LeaseForm: string implements SystemCommand {
	case Delete = 'deleteDhcp6Lease';

	public const string PAGE = '/status/dhcpv6-leases';

	public function path(): string {
		return '/api/v1' . self::PAGE . '/delete';
	}

	public function permission(): ApiPermission {
		return ApiPermission::DeleteDhcp6Lease;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'address' => ['type' => 'string', 'format' => 'ipv6', 'maxBytes' => 45, 'required' => true, 'label' => 'IPv6 address or prefix'],
			'type' => ['type' => 'enum', 'choices' => ['na', 'pd'], 'required' => true, 'label' => 'Type'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$authorize($store->document());
		try {
			$state = new PrivateServiceState(getenv('FREESENSE_KEA6_DIR') ?: '/var/db/freesense-kea6');
			$state->exclusive(static fn() => (new Dhcp6Service($state))->deleteLease(inet_ntop(inet_pton($values['address'])), $values['type'] === 'pd' ? 'IA_PD' : 'IA_NA'));
		} catch (RuntimeException $error) {
			throw new FormError(503, 'dhcp6_unavailable', $error->getMessage());
		}
		return ['message' => 'Lease deleted.'];
	}
}
