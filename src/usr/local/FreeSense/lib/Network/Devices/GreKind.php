<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/**
 * Interfaces > GREs: `gres/gre` entries with if, remote-addr, the IPv4 and IPv6 tunnel addresses and prefix lengths, link1
 * (add static route), descr and greif.
 */
final readonly class GreKind implements DeviceKind {
	public function key(): string {
		return 'gre';
	}

	public function path(): array {
		return ['gres', 'gre'];
	}

	public function names(array $record): array {
		return [(string)($record['greif'] ?? '')];
	}

	public function parents(array $record, DOMDocument $doc): array {
		$device = TunnelEndpoint::device($doc, (string)($record['if'] ?? ''));
		return $device === null ? [] : [$device];
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return 'GRE to ' . ($record['remote-addr'] ?? '?') . ($descr === '' ? '' : " ($descr)");
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$parent = TunnelEndpoint::parent($values, $doc);
		$remote = TunnelEndpoint::host($values, 'remote-addr', 'The remote address must be a valid IP address.');
		if (!TunnelEndpoint::hasFamily($doc, $observed, $parent, str_contains($remote, ':'))) {
			throw new InvalidField('remote-addr', 'The parent interface has no address of the remote address family.');
		}
		$record = ['if' => $parent, 'tunnel-local-addr' => '', 'tunnel-remote-addr' => '', 'tunnel-local-addr6' => '', 'tunnel-remote-addr6' => '',
			'tunnel-remote-net' => '', 'tunnel-remote-net6' => '', 'remote-addr' => $remote, 'descr' => DeviceFields::text($values, 'descr')];
		$any = false;
		foreach (['' => ['IPv4', false, 32], '6' => ['IPv6', true, 128]] as $suffix => [$family, $v6, $width]) {
			if (DeviceFields::text($values, "tunnel-local-addr$suffix") === '' && DeviceFields::text($values, "tunnel-remote-addr$suffix") === '') {
				continue;
			}
			$any = true;
			$record["tunnel-local-addr$suffix"] = TunnelEndpoint::host($values, "tunnel-local-addr$suffix", "The $family local tunnel address must be a valid $family address.", $v6);
			$record["tunnel-remote-addr$suffix"] = TunnelEndpoint::host($values, "tunnel-remote-addr$suffix", "The $family remote tunnel address must be a valid $family address.", $v6);
			$record["tunnel-remote-net$suffix"] = DeviceFields::integer($values, "tunnel-remote-net$suffix", 1, $width, "The $family tunnel subnet must be an integer between 1 and $width.");
		}
		if (!$any) {
			throw new InvalidField('tunnel-local-addr', 'The tunnel needs either a valid IPv4 or IPv6 tunnel configuration.');
		}
		foreach ($others as $other) {
			foreach (['', '6'] as $suffix) {
				if (($other['if'] ?? '') === $parent && $record["tunnel-remote-addr$suffix"] !== ''
					&& ($other["tunnel-remote-addr$suffix"] ?? '') === $record["tunnel-remote-addr$suffix"]) {
					throw new InvalidField("tunnel-remote-addr$suffix", 'A GRE tunnel with the same tunnel network is already defined.');
				}
			}
		}
		if (($values['link1'] ?? false) === true) {
			$record['link1'] = '';
		}
		$name = (string)($previous['greif'] ?? '');
		if ($name === '') {
			$name = DeviceFields::nextName('gre', [...array_map(static fn(array $other): string => (string)($other['greif'] ?? ''), $others), ...array_keys($observed)]);
		}
		return $record + ['greif' => $name];
	}

	public function titles(): array {
		return ['GRE Interfaces', 'GRE'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['if' => DeviceFields::line('Parent Interface', 40), 'remote-addr' => DeviceFields::line('Remote Address', 45),
			'tunnel-local-addr' => DeviceFields::line('IPv4 Local Tunnel Address', 15), 'tunnel-remote-addr' => DeviceFields::line('IPv4 Remote Tunnel Address', 15),
			'tunnel-remote-net' => DeviceFields::line('IPv4 Tunnel subnet', 2), 'tunnel-local-addr6' => DeviceFields::line('IPv6 Local Tunnel Address', 45),
			'tunnel-remote-addr6' => DeviceFields::line('IPv6 Remote Tunnel Address', 45), 'tunnel-remote-net6' => DeviceFields::line('IPv6 Tunnel subnet', 3),
			'link1' => DeviceFields::flag('Add Static Route'), 'descr' => DeviceFields::description()];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		return ['if' => DeviceFields::pairs(TunnelEndpoint::choices($doc))];
	}

	public function values(?array $record): array {
		$values = ['if' => $record['if'] ?? '', 'remote-addr' => $record['remote-addr'] ?? '', 'link1' => isset($record['link1']), 'descr' => $record['descr'] ?? ''];
		foreach (['tunnel-local-addr', 'tunnel-remote-addr', 'tunnel-local-addr6', 'tunnel-remote-addr6'] as $field) {
			$values[$field] = $record[$field] ?? '';
		}
		return $values + ['tunnel-remote-net' => ($record['tunnel-remote-net'] ?? '') ?: '32', 'tunnel-remote-net6' => ($record['tunnel-remote-net6'] ?? '') ?: '128'];
	}

	public function columns(): array {
		return ['Parent', 'Tunnel to ...', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		$parent = (string)($record['if'] ?? '');
		return [TunnelEndpoint::choices($doc)[$parent] ?? $parent, $record['remote-addr'] ?? '', $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = (string)($record['greif'] ?? '');
		$remote = (string)($record['remote-addr'] ?? '');
		$outer6 = str_contains($remote, ':');
		$source = TunnelEndpoint::address($doc, $observed, (string)($record['if'] ?? ''), $outer6);
		$needs = $this->parents($record, $doc);
		if ($source === null) {
			return [new DeviceUnit($name, $needs, null, pending: 'The parent interface has no address of the remote address family yet.')];
		}
		$gre = static fn(string ...$arguments): array => DeviceUnit::ifconfig($name, ...$arguments);
		// The order of gre(4): the outer endpoints first, then the inner addresses.
		$commands = [$gre('create'), $outer6 ? $gre('inet6', 'tunnel', $source, $remote) : $gre('tunnel', $source, $remote)];
		$extra = [];
		if (($record['tunnel-local-addr'] ?? '') !== '') {
			$bits = (int)(($record['tunnel-remote-net'] ?? '') ?: 32);
			$commands[] = $gre('inet', (string)$record['tunnel-local-addr'], (string)$record['tunnel-remote-addr'], 'netmask', TunnelEndpoint::mask($bits));
			if (isset($record['link1'])) {
				$extra[] = ['/sbin/route', '-q', '-n', 'add', '-inet', "{$record['tunnel-remote-addr']}/$bits", (string)$record['tunnel-local-addr']];
			}
		}
		if (($record['tunnel-local-addr6'] ?? '') !== '') {
			$commands[] = $gre('inet6', (string)$record['tunnel-local-addr6'], (string)$record['tunnel-remote-addr6'], 'prefixlen', '128');
			if (isset($record['link1'])) {
				$extra[] = ['/sbin/route', '-q', '-n', 'add', '-inet6', "{$record['tunnel-remote-addr6']}/" . (($record['tunnel-remote-net6'] ?? '') ?: '128'),
					(string)$record['tunnel-local-addr6']];
			}
		}
		$commands[] = $gre('up');
		return [new DeviceUnit($name, $needs, $commands, $extra)];
	}
}
