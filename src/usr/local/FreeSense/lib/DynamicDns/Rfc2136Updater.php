<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\DynamicDns\Net\CurlHttpClient;
use FreeSense\DynamicDns\Net\HttpClient;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use Throwable;

/**
 * RFC 2136 updates with nsupdate: a TSIG key file and a command file in a private directory, both removed after the run.
 * A and AAAA are replaced when the address changed, 25 days passed or the update is forced.
 */
final readonly class Rfc2136Updater {
	public const string NSUPDATE = '/usr/local/bin/nsupdate';
	private const int MAX_AGE = 25 * 86400;

	/**
	 * @param Closure(list<string>):CommandOutput $command
	 * @param Closure(int,string):void $log
	 * @param ?Closure():int $clock
	 */
	public function __construct(private string $directory, private UpdateState $state, private SourceAddresses $sources, private HttpClient $client,
		private Closure $command, private Closure $log, private ?Closure $clock = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self($store->directory, new UpdateState($store->directory), new SourceAddresses(store: $store), new CurlHttpClient(),
			static fn(array $argv): CommandOutput => CommandOutput::read($argv, 4096),
			static function (int $priority, string $line): void {
				openlog('dyndns', LOG_PID, LOG_DAEMON);
				syslog($priority, $line);
				closelog();
			});
	}

	/** @return array{ok:bool,message:string,changed:bool} */
	public function update(DOMDocument $document, Rfc2136Client $client, bool $force = false): array {
		$host = rtrim($client->text('host'), '.');
		try {
			$interface = $client->interface();
			$source4 = $this->sources->resolve($document, $interface, 4);
			$source6 = $this->sources->resolve($document, $interface, 6);
			$ipv4 = $source4->address;
			if ($client->flag('usepublicip') && $ipv4 !== null) {
				$ipv4 = (new PublicAddress($this->client))->detect($document, $source4, 'default');
				if ($ipv4 === null || !PublicAddress::isPublic($ipv4)) {
					return $this->failed($client, $host, 'The public IP address cannot be determined.');
				}
			}
			$ipv6 = $source6->address;
			$type = $client->recordType();
			if ($type === 'AAAA') $ipv4 = null;
			if ($type === 'A') $ipv6 = null;
			if ($ipv4 === null && $ipv6 === null) {
				return $this->failed($client, $host, 'The interface has no address for the record type.');
			}
			$state = $this->state->get($client->stateKey());
			$now = $this->now();
			$commands = '';
			$next = ['ipv4' => null, 'ipv6' => null];
			$changed = false;
			foreach (['A' => ['ipv4', $ipv4], 'AAAA' => ['ipv6', $ipv6]] as $record => [$slot, $address]) {
				if ($address === null) continue;
				$cached = $state[$slot] ?? null;
				$next[$slot] = is_array($cached) ? $cached : null;
				if (!$force && is_array($cached) && ($cached[0] ?? null) === $address && $now - (int)($cached[1] ?? 0) <= self::MAX_AGE) {
					($this->log)(LOG_INFO, "Not updating $host $record record because the IP address has not changed.");
					continue;
				}
				$commands .= "update delete $host. $record\nupdate add $host. " . (int)$client->text('ttl') . " $record $address\n";
				$next[$slot] = [$address, $now];
				$changed = true;
			}
			if (!$changed) {
				$this->record($client, ['status' => 'ok', 'message' => 'The IP address has not changed.'] + $next);
				return ['ok' => true, 'message' => 'The IP address has not changed.', 'changed' => false];
			}
			$server = $client->text('server');
			$head = ($server === '' ? '' : "server $server\n") . ($client->text('zone') === '' ? '' : "zone {$client->text('zone')}\n");
			$bind = $this->bindAddress($document, $client, $source4->address, $source6->address);
			$commands = $head . $commands . ($bind === null ? '' : "local $bind\n") . "\n";
			if (!$this->run($client, $commands)) {
				return $this->failed($client, $host, 'nsupdate failed. Check the server, key name and key.');
			}
			$this->record($client, ['status' => 'ok', 'message' => 'DNS record updated.', 'updated' => $now] + $next);
			($this->log)(LOG_INFO, "($host): DNS record updated.");
			return ['ok' => true, 'message' => 'DNS record updated.', 'changed' => true];
		} catch (Throwable $error) {
			($this->log)(LOG_ERR, "($host): " . $error::class);
			return $this->failed($client, $host, 'The update could not be completed.');
		}
	}

	/** @return int the number of failed clients */
	public function updateAll(DOMDocument $document, ?string $interface = null, bool $force = false): int {
		$failed = 0;
		foreach (Rfc2136Clients::all($document) as $client) {
			if (!$client->enabled() || ($interface !== null && $client->interface() !== $interface)) continue;
			if (!$this->update($document, $client, $force)['ok']) $failed++;
		}
		return $failed;
	}

	/** Update clients whose interface addresses changed since the last look. */
	public function watch(DOMDocument $document): void {
		foreach (Rfc2136Clients::all($document) as $client) {
			if (!$client->enabled()) continue;
			$source4 = $this->sources->resolve($document, $client->interface(), 4);
			$source6 = $this->sources->resolve($document, $client->interface(), 6);
			$signature = ($source4->role ?? $source6->role ?? '') . '|' . ($source4->address ?? '') . '|' . ($source6->address ?? '');
			if (($this->state->get($client->stateKey())['signature'] ?? null) === $signature) continue;
			$this->record($client, ['signature' => $signature]);
			if ($source4->address !== null || $source6->address !== null) $this->update($document, $client);
		}
	}

	/** The `local` address: the Update Source, narrowed by the Update Source Family; null leaves nsupdate to choose. */
	private function bindAddress(DOMDocument $document, Rfc2136Client $client, ?string $ipv4, ?string $ipv6): ?string {
		$source = $client->text('updatesource');
		if ($source === 'none') return null;
		if ($source !== '') {
			if ($source === ResolverInterfaces::LOCALHOST) {
				[$ipv4, $ipv6] = ['127.0.0.1', '::1'];
			} elseif (str_starts_with($source, '_lloc')) {
				$ipv4 = null;
				$ipv6 = ResolverInterfaces::addresses($document, $source, (new SnapshotCollector())->collect(), true)[0]['address'] ?? null;
			} else {
				$ipv4 = $this->sources->resolve($document, $source, 4)->address;
				$ipv6 = $this->sources->resolve($document, $source, 6)->address;
			}
		}
		return match ($client->text('updatesourcefamily')) {
			'inet' => $ipv4,
			'inet6' => $ipv6,
			default => $ipv4 ?? $ipv6,
		};
	}

	private function run(Rfc2136Client $client, string $commands): bool {
		$suffix = bin2hex(random_bytes(8));
		$key = $this->directory . "/.nsupdate-key-$suffix";
		$input = $this->directory . "/.nsupdate-commands-$suffix";
		try {
			PrivateFile::replace($key, 'key "' . rtrim($client->text('keyname'), '.') . ".\" {\n\talgorithm "
				. ($client->text('keyalgorithm') ?: 'hmac-md5') . ";\n\tsecret \"" . $client->text('keydata') . "\";\n};\n");
			PrivateFile::replace($input, $commands);
			$argv = [self::NSUPDATE, '-t', '60', '-k', $key, ...($client->flag('usetcp') ? ['-v'] : []), $input];
			return ($this->command)($argv)->exitCode === 0;
		} finally {
			foreach ([$key, $input] as $file) {
				if (is_file($file)) unlink($file);
			}
		}
	}

	private function failed(Rfc2136Client $client, string $host, string $message): array {
		$this->record($client, ['status' => 'fail', 'message' => $message]);
		($this->log)(LOG_ERR, "($host): $message");
		return ['ok' => false, 'message' => $message, 'changed' => false];
	}

	/** @param array<string,mixed> $fields null removes a field */
	private function record(Rfc2136Client $client, array $fields): void {
		$now = $this->now();
		$this->state->change($client->stateKey(), static fn(array $entry): array => array_filter($fields + $entry + ['attempted' => $now],
			static fn(mixed $value): bool => $value !== null));
	}

	private function now(): int {
		return $this->clock === null ? time() : ($this->clock)();
	}
}
