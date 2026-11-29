<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\PrivateFile;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;

/**
 * Replaces the pinned kea2unbound for DHCPv4 and DHCPv6: names that clients send with an active lease become A/AAAA and PTR
 * records in the local resolver. A subnet registers when the resolver is enabled and its DNS Registration policy resolves to
 * enabled (subnet policy, then the server default `kea/dnsreg` or `kea6/dnsreg`, or the resolver's "Register DHCP leases").
 * The records are written to a resolver include (kept across resolver restarts) and pushed into the running resolver without
 * a reload.
 */
final readonly class LeaseRegistration {
	public const string DIRECTORY = '/var/db/freesense-dhcp-dns';
	public const string INCLUDE = self::DIRECTORY . '/leases.conf';
	private const string LABEL = '/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/';

	/** @param Closure(list<string>):int|null $control runs local-unbound-control with the given arguments */
	public function __construct(private string $include = self::INCLUDE, private ?string $resolverConfig = null, private ?Closure $control = null) {}

	/** Whether any subnet of the family registers leases, so the resolver includes the lease file. */
	public static function wanted(DOMDocument $doc): bool {
		return self::subnetPolicies($doc, 4) !== [] || self::subnetPolicies($doc, 6) !== [];
	}

	/**
	 * Registering subnets of one family: role => domain fallback. DHCPv4 subnet IDs follow the role (Scope::id()); DHCPv6 subnet IDs are the
	 * dhcpdv6 record positions (see Dhcp6Server).
	 * @return array<string,string>
	 */
	public static function subnetPolicies(DOMDocument $doc, int $family): array {
		try {
			if (!ResolverSettings::fromDocument($doc)->enabled) {
				return [];
			}
		} catch (InvalidArgumentException) {
			return [];
		}
		$path = new DOMXPath($doc);
		$default = $path->query('/freesense/' . ($family === 6 ? 'kea6' : 'kea') . '/dnsreg')->length > 0
			|| $path->query('/freesense/unbound/regdhcp')->length > 0;
		$system = trim($path->evaluate('string(/freesense/system/domain)'));
		$result = [];
		foreach ($path->query('/freesense/' . ($family === 6 ? 'dhcpdv6' : 'dhcpd') . '/*') as $record) {
			if (!$record instanceof DOMElement || $path->query('enable', $record)->length === 0) {
				continue;
			}
			$policy = trim($path->evaluate('string(dnsregpolicy)', $record));
			if ($policy === 'enable' || (($policy === '' || $policy === 'default') && $default)) {
				$domain = trim($path->evaluate('string(domain)', $record));
				$result[$record->tagName] = $domain !== '' ? $domain : ($system !== '' ? $system : DhcpRegistration::FALLBACK_DOMAIN);
			}
		}
		return $result;
	}

	/**
	 * Unbound local-data records for active leases with a valid client host name.
	 * @param list<array<string,mixed>> $leases Kea lease rows
	 * @param array<int,string> $domains subnet id => domain fallback for the registering subnets
	 * @return list<string>
	 */
	public static function records(array $leases, array $domains, int $family, int $now): array {
		$records = [];
		foreach ($leases as $lease) {
			if (!is_array($lease) || ($lease['state'] ?? null) !== 0 || !isset($domains[$lease['subnet-id'] ?? -1])
				|| ($family === 6 && ($lease['type'] ?? null) !== 'IA_NA')) {
				continue;
			}
			$address = IpLiteral::parse((string)($lease['ip-address'] ?? ''));
			$lifetime = $lease['valid-lft'] ?? null;
			$start = $lease['cltt'] ?? null;
			if ($address?->version() !== $family || $address->prefix !== null || !is_int($lifetime) || !is_int($start)
				|| ($lifetime !== 4294967295 && $start + $lifetime <= $now)) {
				continue;
			}
			$host = strtok((string)($lease['hostname'] ?? ''), '.');
			if (!is_string($host) || !preg_match(self::LABEL, $host)) {
				continue;
			}
			$search = $lease['user-context']['ISC']['binding-variables']['domain-search'] ?? null;
			$domain = rtrim(is_string($search) && $search !== '' ? $search : $domains[$lease['subnet-id']], '.');
			if (!preg_match('/\A(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/', $domain)
				|| strlen("$host.$domain") > 253) {
				continue;
			}
			$name = strtolower("$host.$domain.");
			$ttl = max(1, intdiv(min($lifetime, 4294967294), 3));
			$ip = $address->selector();
			$records[] = "$name $ttl IN " . ($family === 6 ? 'AAAA' : 'A') . " $ip";
			$records[] = self::pointer($ip) . " $ttl IN PTR $name";
		}
		$records = array_values(array_unique($records));
		sort($records, SORT_STRING);
		return $records;
	}

	public static function pointer(string $ip): string {
		$packed = inet_pton($ip);
		if (strlen($packed) === 4) {
			return implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa.';
		}
		return implode('.', array_reverse(str_split(bin2hex($packed)))) . '.ip6.arpa.';
	}

	/** The records currently in the include file. @return list<string> */
	public function current(): array {
		if (!is_file($this->include)) {
			return [];
		}
		$records = [];
		foreach (explode("\n", (string)file_get_contents($this->include, length: 8388608)) as $line) {
			if (preg_match('/\A  local-data: "([^"\\\\]+)"\z/', $line, $match)) {
				$records[] = $match[1];
			}
		}
		return $records;
	}

	public static function includeText(array $records): string {
		return "server:\n" . implode('', array_map(static fn(string $record): string => "  local-data: \"$record\"\n", $records));
	}

	public function ensureInclude(): void {
		new \FreeSense\System\PrivateServiceState(dirname($this->include));
		if (!is_file($this->include)) {
			PrivateFile::replace($this->include, self::includeText([]));
			chmod($this->include, 0644);
		}
	}

	/** Write the include, then remove stale and add new names in the running resolver. @return array{added:int,removed:int} */
	public function sync(array $records): array {
		$old = $this->current();
		if ($old === $records && is_file($this->include)) {
			return ['added' => 0, 'removed' => 0];
		}
		$this->ensureInclude();
		PrivateFile::replace($this->include, self::includeText($records));
		$names = static fn(array $list): array => array_values(array_unique(array_map(static fn(string $r): string => explode(' ', $r, 2)[0], $list)));
		$stale = array_diff($old, $records);
		$fresh = array_diff($records, $old);
		$removed = 0;
		// A name loses all of its records; the wanted records of a touched name are added again below.
		$touched = array_values(array_intersect($names($stale), $names($records)));
		foreach ($names($stale) as $name) {
			$this->run(['local_data_remove', $name]);
			++$removed;
		}
		foreach ($records as $record) {
			if (in_array($record, $fresh, true) || in_array(explode(' ', $record, 2)[0], $touched, true)) {
				$this->run(['local_data', $record]);
			}
		}
		return ['added' => count($fresh), 'removed' => $removed];
	}

	private function run(array $arguments): void {
		if ($this->control !== null) {
			($this->control)($arguments);
			return;
		}
		if ($this->resolverConfig === null || !is_file($this->resolverConfig)) {
			return; // The resolver is stopped; it reads the include when it starts.
		}
		CommandOutput::read(['/bin/timeout', '2', '/usr/sbin/local-unbound-control', '-c', $this->resolverConfig, ...$arguments], 4096);
	}
}
