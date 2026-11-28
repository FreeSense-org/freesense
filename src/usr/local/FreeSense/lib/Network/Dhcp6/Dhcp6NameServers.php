<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Dhcp6;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\AtomicTextFile;
use FreeSense\Validation\TextFormat;

/**
 * The name servers and search domains a DHCPv6/SLAAC interface learned, in the 1.2 files `/var/etc/nameserver_v6<role>` and
 * `/var/etc/searchdomain_v6<role>` (1.2 rc.newwanipv6). System\GeneralApply reads every `nameserver_*` and `searchdomain_*`
 * file into /etc/resolv.conf when General Setup "DNS Server Override" (`dnsallowoverride`) is on, as 1.2 system_resolvconf did.
 * A lease that ends removes the files. Returns whether anything changed, so the caller rewrites the resolver only then.
 */
final readonly class Dhcp6NameServers {
	public const int MAX = 8;

	public function __construct(private string $directory = '/var/etc', private AtomicTextFile $files = new AtomicTextFile()) {}

	/** @param list<string> $servers @param list<string> $domains */
	public function update(string $role, array $servers, array $domains): bool {
		$valid = array_values(array_slice(array_unique(array_filter($servers,
			static fn(string $s): bool => filter_var($s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false)), 0, self::MAX));
		$names = array_values(array_slice(array_unique(array_filter($domains,
			static fn(string $d): bool => TextFormat::Hostname->accepts($d))), 0, self::MAX));
		$changed = $this->put($this->path('nameserver_v6', $role), $valid === [] ? null : implode("\n", $valid) . "\n");
		return $this->put($this->path('searchdomain_v6', $role), $names === [] ? null : implode("\n", $names) . "\n") || $changed;
	}

	public function remove(string $role): bool {
		return $this->update($role, [], []);
	}

	private function path(string $prefix, string $role): string {
		if (!InterfaceBinding::validRole($role)) {
			throw new \InvalidArgumentException('Invalid interface role.');
		}
		return $this->directory . '/' . $prefix . $role;
	}

	private function put(string $file, ?string $text): bool {
		$current = is_file($file) ? file_get_contents($file, length: 4096) : null;
		if ($current === ($text ?? null) || ($current === false && $text === null)) {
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
