<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Dhcp6\Dhcp6Client;
use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\Dhcp6Service;
use RuntimeException;

/**
 * DHCPv6 client actions of the interface page and Status > Interfaces: apply the saved DHCPv6/SLAAC settings to the running
 * client, and the pinned Status > Interfaces "Release"/"Renew" of one DHCPv6 interface (dhcpcd -k / -n).
 */
enum Dhcp6ClientForm: string implements SystemCommand {
	case Apply = 'applyDhcp6Client';
	case Renew = 'renewDhcp6Client';
	case Release = 'releaseDhcp6Client';

	public const string PATH = '/api/v1/interfaces/dhcp6';

	public function path(): string {
		return self::PATH . '/' . ['applyDhcp6Client' => 'apply', 'renewDhcp6Client' => 'renew', 'releaseDhcp6Client' => 'release'][$this->value];
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditWanSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::Apply ? [] : ['role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32,
			'format' => 'assignedRole', 'label' => 'Interface']];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?Dhcp6Client $client = null): array {
		try {
			return $store->withLockedDocument(function (DOMDocument $doc) use ($authorize, $values, $client): array {
				$authorize($doc);
				$client ??= new Dhcp6Client();
				if ($this === self::Apply) {
					$service = new Dhcp6Service($client);
					$state = $service->apply($doc);
					$message = $state === 'running' ? 'The DHCPv6 client runs with the saved settings.' : 'The DHCPv6 client is stopped: no interface uses DHCPv6 or SLAAC.';
					foreach ($service->applyTunnels($doc) as $role => $result) {
						$message .= ' ' . ($result === 'up' ? 'The 6rd/6to4 tunnel of ' . strtoupper($role) . ' is up.'
							: 'The 6rd/6to4 tunnel of ' . strtoupper($role) . ' is not up: ' . $result);
					}
					return ['state' => $state, 'message' => $message];
				}
				$found = array_values(array_filter(Dhcp6ClientSettings::fromDocument($doc),
					static fn(Dhcp6ClientSettings $settings): bool => $settings->role === $values['role'] && $settings->mode === 'dhcp6'));
				if ($found === []) {
					throw new FormError(422, 'invalid_fields', 'This interface does not use DHCPv6.', ['role' => 'This interface does not use DHCPv6.']);
				}
				if ($this === self::Renew) {
					$client->renew($found[0]->device);
					return ['message' => 'Asked the DHCPv6 server again for the address and prefix of ' . strtoupper($values['role']) . '.'];
				}
				$client->release($found[0]->device);
				return ['message' => 'Released the DHCPv6 address and prefix of ' . strtoupper($values['role']) . '. Use Renew to ask again.'];
			});
		} catch (FormError $error) {
			throw $error;
		} catch (RuntimeException) {
			throw new FormError(409, 'service_unavailable', 'The DHCPv6 client could not do this now. Check that it is running.');
		}
	}
}
