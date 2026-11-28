<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use DomainException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Immutable logical-to-native bindings reviewed with a local firewall policy. */
abstract readonly class ScopedRuleLinks {
	final protected function __construct(public array $input, private array $needed) {}

	/** @return array<string,bool> Each referenced role and whether it requires a saved IPv4 network. */
	abstract protected static function required(array $rules): array;
	abstract protected static function requireFlags(array $devices, string $device): void;

	protected function requireRules(array $rules): void {}

	private static function resolve(DOMDocument $doc, array $needed): array {
		$result = [];
		foreach (InterfaceBinding::internalBindings($doc, array_keys($needed)) as $role => $binding) {
			$result[$role] = ['device' => $binding->device];
			if ($needed[$role]) {
				$result[$role]['network'] = $binding->configuredIpv4Network();
			}
		}
		return $result;
	}

	public static function fromDocument(DOMDocument $doc, array $rules): ?static {
		$needed = static::required($rules);
		return $needed === [] ? null : static::fromInput(self::resolve($doc, $needed), $rules);
	}

	public static function fromInput(mixed $input, array $rules): ?static {
		$needed = static::required($rules);
		if (!is_array($input) || array_diff_key($input, $needed) || array_diff_key($needed, $input)) {
			throw new InvalidArgumentException('The confirmed policy must contain exactly its referenced local firewall links.');
		}
		$seen = [];
		foreach ($needed as $role => $subnet) {
			$link = $input[$role];
			if (!is_array($link) || count($link) !== ($subnet ? 2 : 1) || !is_string($link['device'] ?? null)
				|| !InterfaceBinding::validDevice($link['device']) || isset($seen[$link['device']])) {
				throw new InvalidArgumentException('Each local firewall link requires its own resolved device.');
			}
			$seen[$link['device']] = true;
			if ($subnet && (!is_string($link['network'] ?? null) || !TextFormat::Ipv4Network->accepts($link['network'])
				|| str_ends_with($link['network'], '/0'))) {
				throw new InvalidArgumentException('A local IPv4 ingress rule needs a bounded, aligned on-link network.');
			}
			$input[$role] = ['device' => $link['device']] + ($subnet ? ['network' => $link['network']] : []);
		}
		ksort($input, SORT_STRING);
		if ($needed === []) {
			return null;
		}
		$links = new static($input, $needed);
		$links->requireRules($rules);
		return $links;
	}

	public function device(string $role): string {
		return $this->input[$role]['device'] ?? throw new InvalidArgumentException('Missing local firewall link.');
	}

	public function network(string $role): string {
		return $this->input[$role]['network'] ?? throw new InvalidArgumentException('Missing local source network.');
	}

	public function requirePolicyLinks(?string $lan, ?string $wan): void {
		foreach ($this->input as $role => $link) {
			if (($role === 'lan') !== ($link['device'] === $lan) || $link['device'] === $wan) {
				throw new InvalidArgumentException('The confirmed local firewall links conflict with the firewall assignments.');
			}
		}
	}

	public function requireAssignments(DOMDocument $doc): void {
		if (self::resolve($doc, $this->needed) !== $this->input) {
			throw new DomainException('The assigned local firewall links differ from the reviewed firewall policy.');
		}
	}

	public function requireDevices(array $devices): void {
		foreach ($this->input as $link) {
			$device = $link['device'];
			static::requireFlags($devices, $device);
			if (isset($link['network']) && !LanAddress::hasSourceNetwork($devices[$device]['inet'] ?? [], $link['network'])) {
				throw new DomainException('The confirmed local source network differs from the live interface.');
			}
		}
	}
}
