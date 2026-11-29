<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use Closure;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/**
 * One address match of a translation in one address family: `any`, `self`, `network:<role>`, `address:<role>`, `@alias` or a
 * literal host or aligned network. `value` is the stored spelling.
 */
final readonly class NatSelector {
	public const string INET = 'inet';
	public const string INET6 = 'inet6';

	private function __construct(public string $value) {}

	public static function parse(mixed $value, string $family, string $field): self {
		if ($value === 'any' || InterfaceSelectors::stored($value)
			|| (is_string($value) && str_starts_with($value, '@') && AliasGraph::validName(substr($value, 1)))) {
			return new self($value);
		}
		$literal = is_string($value) ? self::literal($value, $family) : null;
		if ($literal === null) {
			throw new InvalidField($field, $family === self::INET6
				? 'Enter any, an IPv6 address or aligned prefix, @AddressAlias or an interface address.'
				: 'Enter any, an IPv4 host or network, @AddressAlias or an interface address.');
		}
		return new self($literal->prefix === 0 ? 'any' : $literal->selector());
	}

	/** A literal host or aligned network of the family; IPv6 link-local addresses cannot cross interfaces and are refused. */
	public static function literal(string $value, string $family): ?IpLiteral {
		$ip = IpLiteral::parse($value);
		if ($ip === null || $ip->version() !== ($family === self::INET6 ? 6 : 4) || ($ip->prefix !== null && !$ip->isNetwork())) {
			return null;
		}
		return $family === self::INET6 && self::linkLocal($ip) ? null : $ip;
	}

	public static function linkLocal(IpLiteral $ip): bool {
		return $ip->version() === 6 && ($ip->prefix ?? 128) >= 10 && $ip->overlaps(IpLiteral::parse('fe80::/10'));
	}

	public function alias(): ?string {
		return str_starts_with($this->value, '@') ? substr($this->value, 1) : null;
	}

	/** The role of an interface selector. */
	public function role(): ?string {
		return $this->value !== 'self' && InterfaceSelectors::stored($this->value) ? explode(':', $this->value, 2)[1] : null;
	}

	/** @param Closure(string):string $device the device of a role */
	public function operand(?AliasTables $tables, Closure $device): string {
		if ($this->value === 'self') {
			return '(self)';
		}
		if ($this->role() !== null) {
			[$kind, $role] = explode(':', $this->value, 2);
			return '(' . $device($role) . ($kind === 'network' ? ':network)' : ':0)');
		}
		return $this->alias() === null ? $this->value : $tables->operand($this->value);
	}
}
