<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;

/**
 * DNS Resolver "Register connected OpenVPN clients" (`unbound/regovpnclients`, the pinned openvpn.learn-address.sh): OpenVPN calls
 * `learn-address` when a client address is added, updated or deleted. The client's common name gets `CN.DOMAIN` and `CN` A/AAAA
 * records and the PTR record in the running resolver (local-unbound-control, no reload) and in a resolver include that survives a
 * resolver restart. The domain is the server's "DNS Default Domain", else the system domain.
 */
final readonly class ClientRegistration {
	public const string DIRECTORY = '/var/db/freesense-openvpn-dns';
	public const string INCLUDE = self::DIRECTORY . '/clients.conf';
	public const string RESOLVER = '/var/run/freesense-resolver/active.conf';
	private const string NAME = '/\A[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})\z/';

	/** @param ?Closure(list<string>):void $control runs local-unbound-control with the arguments (tests) */
	public function __construct(private string $directory = self::DIRECTORY, private string $resolver = self::RESOLVER, private ?Closure $control = null) {}

	/** The resolver is enabled with the registration switch and a tun server registers its clients. */
	public static function wanted(DOMDocument $doc): bool {
		$path = new DOMXPath($doc);
		if (!$path->evaluate('boolean(/*/unbound/enable)') || !$path->evaluate('boolean(/*/unbound/regovpnclients)')) {
			return false;
		}
		foreach ((new OpenVpnSection($doc))->entries('server') as $server) {
			if (self::registers($server)) {
				return true;
			}
		}
		return false;
	}

	/** The pinned condition for adding learn-address to a server (tun, and a mode where the common name names the client). */
	public static function registers(OpenVpnEntry $server): bool {
		return !$server->disabled() && $server->devMode() === 'tun' && (in_array($server->value('mode'), ['server_tls', 'server_tls_user'], true)
			|| ($server->value('mode') === 'server_user' && $server->value('username_as_common_name') === 'enabled'));
	}

	/** The registration domain of a server, or null when there is none valid. */
	public static function domain(DOMDocument $doc, OpenVpnEntry $server): ?string {
		$domain = $server->value('dns_domain') !== '' ? $server->value('dns_domain') : trim((new DOMXPath($doc))->evaluate('string(/*/system/domain)'));
		return FieldRules::domain($domain) && $domain !== '' ? rtrim($domain, '.') : null;
	}

	/** Handle one learn-address call: add|update ADDRESS CN, or delete ADDRESS. */
	public function learn(string $operation, string $address, string $commonName, string $domain): void {
		$address = explode('/', $address, 2)[0];
		if (!in_array($operation, ['add', 'update', 'delete'], true) || filter_var($address, FILTER_VALIDATE_IP) === false
			|| !FieldRules::domain($domain)) {
			throw new InvalidArgumentException('Invalid learn-address call.');
		}
		$state = new PrivateServiceState($this->directory);
		$state->exclusive(function () use ($operation, $address, $commonName, $domain): void {
			$clients = $this->clients();
			$removed = [];
			if (isset($clients[$address])) {
				$removed[] = $clients[$address];
				unset($clients[$address]);
			}
			if ($operation !== 'delete') {
				if (preg_match(self::NAME, $commonName) !== 1) {
					throw new InvalidArgumentException('The client common name cannot be a DNS name.');
				}
				$family = str_contains($address, ':') ? 6 : 4;
				// One address per name and family: an earlier address of the same client goes (the pinned grep and rm).
				foreach ($clients as $other => $entry) {
					if ($entry['cn'] === $commonName && $entry['domain'] === $domain && (str_contains((string)$other, ':') ? 6 : 4) === $family) {
						$removed[] = $entry + ['address' => (string)$other];
						unset($clients[$other]);
					}
				}
				$clients[$address] = ['cn' => $commonName, 'domain' => $domain];
			}
			$this->ensureInclude();
			PrivateFile::replace($this->directory . '/clients.json', json_encode($clients, JSON_THROW_ON_ERROR));
			PrivateFile::replace(self::includePath($this->directory), self::includeText($clients));
			chmod(self::includePath($this->directory), 0644);
			foreach ($removed as $entry) {
				foreach (self::names($entry['address'] ?? $address, $entry['cn'], $entry['domain']) as $name) {
					$this->run(['local_data_remove', $name]);
				}
			}
			if ($operation !== 'delete') {
				foreach (self::records($address, $commonName, $domain) as $record) {
					$this->run(['local_data', $record]);
				}
			}
		});
	}

	public function ensureInclude(): void {
		new PrivateServiceState($this->directory);
		if (!is_file(self::includePath($this->directory))) {
			PrivateFile::replace(self::includePath($this->directory), "server:\n");
			chmod(self::includePath($this->directory), 0644);
		}
	}

	/** @param array<string,array{cn:string,domain:string}> $clients */
	public static function includeText(array $clients): string {
		$text = "server:\n";
		foreach ($clients as $address => $entry) {
			[$a, $short, $ptr] = self::records((string)$address, $entry['cn'], $entry['domain']);
			$text .= "  local-data: \"$a\"\n  local-data: \"$short\"\n  local-data-ptr: \"$address {$entry['cn']}.{$entry['domain']}\"\n";
		}
		return $text;
	}

	/** @return array{0:string,1:string,2:string} the FQDN record, the short-name record and the PTR record */
	public static function records(string $address, string $commonName, string $domain): array {
		$type = str_contains($address, ':') ? 'AAAA' : 'A';
		return ["$commonName.$domain $type $address", "$commonName $type $address", self::reverse($address) . " PTR $commonName.$domain"];
	}

	/** @return list<string> */
	private static function names(string $address, string $commonName, string $domain): array {
		return ["$commonName.$domain", $commonName, self::reverse($address)];
	}

	public static function reverse(string $address): string {
		if (!str_contains($address, ':')) {
			return implode('.', array_reverse(explode('.', $address))) . '.in-addr.arpa.';
		}
		$hex = bin2hex((string)inet_pton($address));
		return implode('.', array_reverse(str_split($hex))) . '.ip6.arpa.';
	}

	private static function includePath(string $directory): string {
		return $directory === self::DIRECTORY ? self::INCLUDE : $directory . '/clients.conf';
	}

	/** @return array<string,array{cn:string,domain:string}> */
	private function clients(): array {
		$file = $this->directory . '/clients.json';
		$data = is_file($file) ? json_decode((string)file_get_contents($file, length: 1048576), true) : [];
		return is_array($data) ? array_filter($data, static fn(mixed $entry): bool => is_array($entry) && is_string($entry['cn'] ?? null) && is_string($entry['domain'] ?? null)) : [];
	}

	private function run(array $arguments): void {
		if ($this->control !== null) {
			($this->control)($arguments);
			return;
		}
		if (!is_file($this->resolver)) {
			return; // The resolver is stopped; it reads the include when it starts.
		}
		CommandOutput::read(['/bin/timeout', '2', '/usr/sbin/local-unbound-control', '-c', $this->resolver, ...$arguments], 4096);
	}
}
