<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DomainException;
use FreeSense\Auth\LanManagement;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Management\WebUiResolution;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The public LAN tuple confirmed in the firewall journal. Credential rotation keeps its rules identical.
 *
 * Two listeners use it. The WebUI (`lockout` present) follows 1.2: an anti-lockout pass from the LAN interface for those
 * ports unless disabled, and no block, so the operator's rules decide for every other network while the default deny still
 * closes what no rule passes. The console-paired status listener (no `lockout`) passes its one approved client and blocks
 * the port for everyone else.
 */
final readonly class ManagementPermit {
	private function __construct(public array $input) {}

	public static function fromEndpoint(?LanManagement $endpoint): ?self {
		return $endpoint === null ? null : self::fromInput(['device' => $endpoint->device, 'address' => $endpoint->address,
			'prefix' => $endpoint->prefix, 'client' => $endpoint->client, 'port' => $endpoint->port]);
	}

	public static function fromInput(mixed $input): self {
		$webui = is_array($input) && array_key_exists('lockout', $input);
		if (!is_array($input) || count($input) !== ($webui ? 6 : 5) || !is_string($input['device'] ?? null)
			|| !is_string($input['address'] ?? null) || !is_int($input['prefix'] ?? null)
			|| !is_string($input['client'] ?? null) || !is_int($input['port'] ?? null)) {
			throw new InvalidArgumentException('Invalid confirmed LAN management binding.');
		}
		['device' => $device, 'address' => $address, 'prefix' => $prefix, 'client' => $client, 'port' => $port] = $input;
		if (!$webui) {
			LanManagement::validateNetwork($device, $address, $prefix, $client, $port);
			return new self(compact('device', 'address', 'prefix', 'client', 'port'));
		}
		$lockout = $input['lockout'];
		if ($client !== WebUiResolution::ANY_CLIENT || !is_array($lockout) || !array_is_list($lockout) || count($lockout) > 4
			|| array_any($lockout, static fn(mixed $p): bool => !is_int($p) || !PortRange::validPort($p))) {
			throw new InvalidArgumentException('Invalid confirmed WebUI binding.');
		}
		LanManagement::validateNetwork($device, $address, $prefix, LanAddress::network("$address/$prefix"), $port);
		return new self(compact('device', 'address', 'prefix', 'client', 'port', 'lockout'));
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
		if (isset($this->input['lockout'])) {
			$text = '';
			foreach ($this->input['lockout'] as $open) {
				$text .= "pass in$log quick on $lan inet proto tcp from any to $address port $open keep state (if-bound)\n";
			}
			return $text;
		}
		// Check the specific listener before ordinary LAN transit rules. Return traffic uses this LAN-bound state.
		return "pass in$log quick on $lan inet proto tcp from $client to $address port $port keep state (if-bound)\n"
			. "block drop in quick inet proto tcp from any to $address port $port\n";
	}
}
