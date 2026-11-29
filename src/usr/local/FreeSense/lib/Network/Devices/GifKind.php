<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * Interfaces > GIFs: `gifs/gif` entries with if, tunnel-local-addr, tunnel-remote-addr, tunnel-remote-net, remote-addr,
 * descr, link1 (ECN friendly behavior), link2 (no outer source filtering) and gifif.
 */
final readonly class GifKind implements DeviceKind {
	public function key(): string {
		return 'gif';
	}

	public function path(): array {
		return ['gifs', 'gif'];
	}

	public function names(array $record): array {
		return [(string)($record['gifif'] ?? '')];
	}

	public function parents(array $record, DOMDocument $doc): array {
		$device = TunnelEndpoint::device($doc, (string)($record['if'] ?? ''));
		return $device === null ? [] : [$device];
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return 'GIF to ' . ($record['remote-addr'] ?? '?') . ($descr === '' ? '' : " ($descr)");
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$parent = TunnelEndpoint::parent($values, $doc);
		$invalid = 'The tunnel local and tunnel remote fields must have valid IP addresses and must not contain CIDR masks or prefixes.';
		$remote = TunnelEndpoint::host($values, 'remote-addr', $invalid);
		$local = TunnelEndpoint::host($values, 'tunnel-local-addr', $invalid);
		$v6 = str_contains($local, ':');
		$peer = TunnelEndpoint::host($values, 'tunnel-remote-addr', $invalid);
		if (str_contains($peer, ':') !== $v6) {
			$family = $v6 ? 'IPv6' : 'IPv4';
			throw new InvalidField('tunnel-remote-addr', "The gif tunnel remote address must be $family where tunnel local address is $family.");
		}
		$bits = DeviceFields::integer($values, 'tunnel-remote-net', 1, $v6 ? 128 : 32, 'The gif tunnel subnet must be an integer between 1 and ' . ($v6 ? 128 : 32) . '.');
		if (!TunnelEndpoint::hasFamily($doc, $observed, $parent, str_contains($remote, ':'))) {
			throw new InvalidField('remote-addr', 'The parent interface has no address of the remote peer address family.');
		}
		foreach ($others as $other) {
			if (($other['if'] ?? '') === $parent && ($other['tunnel-remote-addr'] ?? '') === $peer) {
				throw new InvalidField('tunnel-remote-addr', "A gif with the network $peer is already defined.");
			}
		}
		$record = ['if' => $parent, 'tunnel-local-addr' => $local, 'tunnel-remote-addr' => $peer, 'tunnel-remote-net' => $bits,
			'remote-addr' => $remote, 'descr' => DeviceFields::text($values, 'descr')];
		foreach (['link1', 'link2'] as $flag) {
			if (($values[$flag] ?? false) === true) {
				$record[$flag] = '';
			}
		}
		$name = (string)($previous['gifif'] ?? '');
		if ($name === '') {
			$name = DeviceFields::nextName('gif', [...array_map(static fn(array $other): string => (string)($other['gifif'] ?? ''), $others), ...array_keys($observed)]);
		}
		return $record + ['gifif' => $name];
	}

	public function titles(): array {
		return ['GIF Interfaces', 'GIF'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['if' => DeviceFields::line('Parent Interface', 40), 'remote-addr' => DeviceFields::line('GIF Remote Address', 45),
			'tunnel-local-addr' => DeviceFields::line('GIF tunnel local address', 45), 'tunnel-remote-addr' => DeviceFields::line('GIF tunnel remote address', 45),
			'tunnel-remote-net' => DeviceFields::line('GIF tunnel subnet', 3), 'link1' => DeviceFields::flag('ECN friendly behavior'),
			'link2' => DeviceFields::flag('Outer Source Filtering: disable it'), 'descr' => DeviceFields::description()];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		return ['if' => DeviceFields::pairs(TunnelEndpoint::choices($doc))];
	}

	public function values(?array $record): array {
		return ['if' => $record['if'] ?? '', 'remote-addr' => $record['remote-addr'] ?? '', 'tunnel-local-addr' => $record['tunnel-local-addr'] ?? '',
			'tunnel-remote-addr' => $record['tunnel-remote-addr'] ?? '', 'tunnel-remote-net' => $record['tunnel-remote-net'] ?? '32',
			'link1' => isset($record['link1']), 'link2' => isset($record['link2']), 'descr' => $record['descr'] ?? ''];
	}

	public function columns(): array {
		return ['Parent', 'Tunnel to ...', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		$parent = (string)($record['if'] ?? '');
		return [TunnelEndpoint::choices($doc)[$parent] ?? $parent, $record['remote-addr'] ?? '', $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = (string)($record['gifif'] ?? '');
		$remote = (string)($record['remote-addr'] ?? '');
		$outer6 = str_contains($remote, ':');
		$source = TunnelEndpoint::address($doc, $observed, (string)($record['if'] ?? ''), $outer6);
		$needs = $this->parents($record, $doc);
		if ($source === null) {
			return [new DeviceUnit($name, $needs, null, pending: 'The parent interface has no address of the remote address family yet.')];
		}
		$local = (string)($record['tunnel-local-addr'] ?? '');
		$peer = (string)($record['tunnel-remote-addr'] ?? '');
		$gif = static fn(string ...$arguments): array => DeviceUnit::ifconfig($name, ...$arguments);
		$commands = [$gif('create'), $outer6 ? $gif('inet6', 'tunnel', $source, $remote) : $gif('tunnel', $source, $remote),
			str_contains($local, ':') ? $gif('inet6', $local, $peer, 'prefixlen', '128')
				: $gif('inet', $local, $peer, 'netmask', TunnelEndpoint::mask((int)($record['tunnel-remote-net'] ?? 32)))];
		foreach (['link1', 'link2'] as $flag) {
			if (isset($record[$flag])) {
				$commands[] = $gif($flag);
			}
		}
		$commands[] = $gif('up');
		// The peer is reached through the parent interface's gateway, also when the default route points elsewhere.
		$gateway = trim((new DOMXPath($doc))->evaluate('string(/freesense/interfaces/' . (preg_match('/\A[a-z0-9]+\z/', (string)($record['if'] ?? '')) === 1
			? $record['if'] : 'none') . '/upstream' . ($outer6 ? '6' : '4') . ')'));
		$extra = @inet_pton($gateway) === false ? [] : [['/sbin/route', '-q', '-n', 'add', '-host', $remote, $gateway]];
		return [new DeviceUnit($name, $needs, $commands, $extra)];
	}
}
