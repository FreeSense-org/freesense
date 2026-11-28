<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use FreeSense\System\AtomicTextFile;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * "Pull DNS" of an OpenVPN client (`dns_add`, the pinned ovpn-dnslinkup): the DNS servers and domains the server pushes
 * (`foreign_option_N` = `dhcp-option DNS|DNS6|DOMAIN|DOMAIN-SEARCH x`) go into the 1.2 files `/var/etc/nameserver_<device>`,
 * `/var/etc/nameserver_v6<device>` and `/var/etc/searchdomain_<device>`, which System\GeneralApply reads into /etc/resolv.conf
 * when General Setup "DNS Server Override" is on. The link going down removes them. Returns whether anything changed.
 */
final readonly class LinkNameServers {
	public const int MAX = 8;

	public function __construct(private string $directory = '/var/etc', private AtomicTextFile $files = new AtomicTextFile()) {}

	/** @param array<string,string> $env the hook environment */
	public function up(string $device, array $env): bool {
		$v4 = $v6 = $domains = [];
		for ($n = 1; $n <= 50; ++$n) {
			$option = $env['foreign_option_' . $n] ?? null;
			if ($option === null) {
				break;
			}
			$parts = explode(' ', trim($option));
			if (($parts[0] ?? '') !== 'dhcp-option' || !isset($parts[2])) {
				continue;
			}
			$value = $parts[2];
			match ($parts[1]) {
				'DNS' => filter_var($value, FILTER_VALIDATE_IP) !== false ? $v4[] = $value : null,
				'DNS6' => filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? $v6[] = $value : null,
				'DOMAIN', 'DOMAIN-SEARCH' => TextFormat::Hostname->accepts($value) ? $domains[] = $value : null,
				default => null,
			};
		}
		$list = static fn(array $items): ?string => $items === [] ? null : implode("\n", array_slice(array_values(array_unique($items)), 0, self::MAX)) . "\n";
		$changed = $this->put($this->path('nameserver_', $device), $list($v4));
		$changed = $this->put($this->path('nameserver_v6', $device), $list($v6)) || $changed;
		return $this->put($this->path('searchdomain_', $device), $list($domains)) || $changed;
	}

	public function down(string $device): bool {
		return $this->up($device, []);
	}

	private function path(string $prefix, string $device): string {
		if (preg_match('/\Aovpn[cs][1-9][0-9]{0,4}\z/', $device) !== 1) {
			throw new InvalidArgumentException('Invalid OpenVPN device.');
		}
		return $this->directory . '/' . $prefix . $device;
	}

	private function put(string $file, ?string $text): bool {
		$current = is_file($file) ? file_get_contents($file, length: 4096) : null;
		if ($current === $text) {
			return false;
		}
		if ($text === null) {
			unlink($file);
		} else {
			$this->files->write($file, $text, 0644);
		}
		return true;
	}
}
