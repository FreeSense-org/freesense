<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\GlobalSettings;
use FreeSense\Dhcp\ServerService;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/* Status > DHCP Leases: "Delete lease" and "Clear all leases" of the running server. */
enum DhcpLeaseForm: string implements SystemCommand {
	case Delete = 'deleteDhcpLease';
	case Clear = 'clearDhcpLeases';

	public function path(): string {
		return DhcpLeaseView::PATH . ($this === self::Delete ? '/delete' : '/clear');
	}

	public function permission(): ApiPermission {
		return ApiPermission::DeleteDhcpLease;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $this === self::Clear ? [] : [
			'address' => ['type' => 'string', 'format' => 'ipv4Unicast', 'maxBytes' => 15, 'required' => true, 'label' => 'IP address'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$authorize($store->document());
		try {
			$state = new PrivateServiceState(GlobalSettings::directory());
			$state->exclusive(function () use ($state, $values): null {
				$service = new ServerService($state);
				$this === self::Delete ? $service->deleteLease($values['address']) : $service->clearLeases();
				return null;
			});
		} catch (RuntimeException $error) {
			throw new FormError(503, 'dhcp_unavailable', $error->getMessage());
		}
		return ['message' => $this === self::Delete ? 'Lease deleted.' : 'All leases were removed.'];
	}
}
