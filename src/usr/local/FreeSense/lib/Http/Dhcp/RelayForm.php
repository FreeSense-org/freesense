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
use FreeSense\Dhcp\Relay;
use FreeSense\Dhcp\RelaySettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use RuntimeException;

/**
 * Services > DHCP Relay (and, through Relay6Form, DHCPv6 Relay: each page owns its own command enum). As pinned, a save
 * reconfigures the relay at once; there is nothing to apply.
 */
enum RelayForm: string implements SystemCommand {
	case Save4 = 'saveDhcpRelay';

	public const string PAGE4 = '/services/dhcp-relay';
	public const string PAGE6 = '/services/dhcpv6-relay';

	public function family(): int {
		return 4;
	}

	public function path(): string {
		return self::pathFor(4);
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcpRelay;
	}

	public function schema(?DOMDocument $document = null): array {
		return self::schemaFor(4, $document);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return self::executeFor(4, $store, $values, $authorize);
	}

	public static function pathFor(int $family): string {
		return '/api/v1' . ($family === 6 ? self::PAGE6 : self::PAGE4);
	}

	public static function schemaFor(int $family, ?DOMDocument $document = null): array {
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => $family === 6 ? 'Enable DHCPv6 Relay' : 'Enable DHCP Relay'],
			'interfaces' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 64, 'unique' => true, 'label' => 'Downstream Interfaces',
				'items' => ['type' => 'string', 'format' => 'assignedRole', 'maxBytes' => 32]],
			'carpStatusVip' => ['type' => 'string', 'required' => true, 'maxBytes' => 64, 'label' => 'CARP Status VIP'],
			'agentOption' => ['type' => 'boolean', 'required' => true, 'label' => 'Append circuit ID and agent ID to requests'],
			'servers' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => RelaySettings::MAX_SERVERS, 'unique' => true,
				'label' => 'Upstream Servers',
				'items' => ['type' => 'string', 'format' => $family === 6 ? 'ipv6' : 'ipv4', 'maxBytes' => 45]],
		];
		$schema = ['method' => 'PUT', 'path' => self::pathFor($family), 'encoding' => 'json', 'fields' => $fields];
		if ($document !== null) {
			$schema['suggestions'] = ['carpStatusVip' => array_combine(RelaySettings::carpChoices($document, $family), RelaySettings::carpChoices($document, $family))];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function executeFor(int $family, ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$saved = $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize, $family): array {
				$authorize($doc);
				return RelaySettings::replace($doc, $family, $values);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, self::schemaFor($family)['fields'], 'Check the relay settings.');
		}
		$name = $family === 6 ? 'DHCPv6 relay' : 'DHCP relay';
		try {
			$state = new PrivateServiceState(getenv('FREESENSE_DHCRELAY' . $family . '_DIR') ?: '/var/run/freesense-dhcrelay' . $family);
			$running = $state->exclusive(static function () use ($state, $family, $store): bool {
				$relay = new Relay($state, $family);
				$plan = $relay->plan($store->document(), (new SnapshotCollector())->collect());
				$relay->apply($plan);
				return $plan !== null;
			});
			return $saved + ['state' => $running ? 'running' : 'stopped', 'message' => "Settings saved. The $name is " . ($running ? 'running.' : 'stopped.')];
		} catch (RuntimeException|InvalidArgumentException $error) {
			return $saved + ['state' => 'failed', 'message' => "Settings saved, but the $name could not start: " . $error->getMessage()];
		}
	}
}
