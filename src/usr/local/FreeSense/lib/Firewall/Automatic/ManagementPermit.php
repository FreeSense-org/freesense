<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DomainException;
use FreeSense\Auth\LanManagement;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/** The public LAN tuple confirmed in the firewall journal. Credential rotation keeps its rules identical. */
final readonly class ManagementPermit {
	private function __construct(public array $input) {}

	public static function fromEndpoint(?LanManagement $endpoint): ?self {
		return $endpoint === null ? null : self::fromInput(['device' => $endpoint->device, 'address' => $endpoint->address,
			'prefix' => $endpoint->prefix, 'client' => $endpoint->client, 'port' => $endpoint->port]);
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || count($input) !== 5 || !is_string($input['device'] ?? null)
			|| !is_string($input['address'] ?? null) || !is_int($input['prefix'] ?? null)
			|| !is_string($input['client'] ?? null) || !is_int($input['port'] ?? null)) {
			throw new InvalidArgumentException('Invalid confirmed LAN management binding.');
		}
		['device' => $device, 'address' => $address, 'prefix' => $prefix, 'client' => $client, 'port' => $port] = $input;
		LanManagement::validateNetwork($device, $address, $prefix, $client, $port);
		return new self(compact('device', 'address', 'prefix', 'client', 'port'));
	}

	public static function fromDocument(DOMDocument $doc): ?self {
		$web = \FreeSense\Management\WebUiSettings::resolve($doc);
		if ($web->active()) {
			return self::fromInput($web->permit());
		}
		$endpoint = LanManagement::fromDocument($doc);
		$endpoint?->requireBinding($doc);
		return self::fromEndpoint($endpoint);
	}

	public function requireAssignments(DOMDocument $doc): void {
		if (self::fromDocument($doc)?->input !== $this->input) {
			throw new DomainException('The console-approved LAN management binding changed.');
		}
	}

	public function requireDevices(array $devices): void {
		['device' => $lan, 'address' => $address, 'prefix' => $prefix] = $this->input;
		InterfaceBinding::requireLinkFlags($devices, $lan);
		$owners = [];
		foreach ($devices as $name => $device) {
			foreach ($device['inet'] ?? [] as $entry) {
				if ($entry['address'] === $address) {
					$owners[] = [$name, $entry['prefix']];
				}
			}
		}
		if ($owners !== [[$lan, $prefix]]) {
			throw new DomainException('The HTTPS address must belong only to the confirmed live LAN.');
		}
	}

	public function render(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$log = $logging->passModifier();
		['device' => $lan, 'address' => $address, 'client' => $client, 'port' => $port] = $this->input;
		// Check the specific listener before ordinary LAN transit rules. Return traffic uses this LAN-bound state.
		return "pass in$log quick on $lan inet proto tcp from $client to $address port $port keep state (if-bound)\n"
			. "block drop in quick inet proto tcp from any to $address port $port\n";
	}
}
