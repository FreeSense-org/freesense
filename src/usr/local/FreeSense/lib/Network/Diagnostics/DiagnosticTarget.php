<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\{InvalidField,TextFormat};

/** One approved unicast diagnostic target and an optional current local source. */
final readonly class DiagnosticTarget {
	private function __construct(public string $host, public ?string $source) {}

	public static function select(string $host, string $family, ?string $source, array $sources): self {
		if (!TextFormat::NetworkHost->accepts($host)) throw new InvalidField('host','Enter a valid hostname or IP address.');
		if (!in_array($family,['ipv4','ipv6'],true)) throw new InvalidField('family','Choose IPv4 or IPv6.');
		$literal = IpLiteral::parse($host);
		$version = $family === 'ipv4' ? 4 : 6;
		if ($literal !== null && $literal->version() !== $version) {
			throw new InvalidField('host','The address must match the selected IP protocol.');
		}
		$binding = $source === null ? null : ($sources[$family][$source] ?? null);
		if ($source !== null && $binding === null) throw new InvalidField('source','Choose a current source address for this IP protocol.');
		$device = $binding['device'] ?? null;
		if ($literal !== null) {
			$host = $literal->selector();
			if ($literal->overlaps(IpLiteral::parse($version === 4 ? '224.0.0.0/4' : 'ff00::/8')) || in_array($host,['0.0.0.0','255.255.255.255','::'],true)) {
				throw new InvalidField('host','Choose a unicast destination.');
			}
			if ($version === 6 && $literal->overlaps(IpLiteral::parse('fe80::/10'))) {
				if ($device === null) throw new InvalidField('source','Select the source interface for this link-local IPv6 address.');
				$host .= '%'.$device;
			}
		}
		return new self($host,$binding['address'] ?? null);
	}
}
