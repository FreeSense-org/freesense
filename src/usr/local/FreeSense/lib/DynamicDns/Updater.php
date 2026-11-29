<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\DynamicDns\Net\CurlHttpClient;
use FreeSense\DynamicDns\Net\HttpClient;
use FreeSense\DynamicDns\Net\Route;
use FreeSense\DynamicDns\Providers\ProviderError;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use Throwable;

/**
 * Brings Dynamic DNS clients up to date. A record is sent when the address changed, nothing was sent yet, the Max Cache Age
 * passed or the update is forced; the outcome is kept for the list, the dashboard and the next comparison.
 */
final readonly class Updater {
	/**
	 * @param Closure(int,string):void $log syslog priority and line
	 * @param ?Closure(string):void $notify announces a successful change
	 * @param Closure(int):void $pause
	 * @param Closure():int $clock
	 */
	public function __construct(private UpdateState $state, private SourceAddresses $sources, private HttpClient $client,
		private Closure $log, private ?Closure $notify = null, private ?Closure $pause = null, private ?Closure $clock = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self(new UpdateState($store->directory), new SourceAddresses(store: $store), new CurlHttpClient(),
			static function (int $priority, string $line): void {
				openlog('dyndns', LOG_PID, LOG_DAEMON);
				syslog($priority, $line);
				closelog();
			},
			static function (string $message) use ($store): void {
				Dispatcher::standard($store)->send(Severity::Info, 'Dynamic DNS updated', $message, 'dyndns', '/services/dynamic-dns');
			});
	}

	/** @return array{ok:bool,message:string,changed:bool} */
	public function update(DOMDocument $document, DynamicDnsClient $client, bool $force = false): array {
		$type = $client->type();
		$name = $client->name();
		$mask = new SecretMask([$client->password(), ProviderCatalog::needsUsername($type) ? '' : $client->text('username'),
			...self::urlSecrets($client->text('updateurl')),
			...(in_array($type, ['porkbun', 'porkbun-v6', 'godaddy', 'godaddy-v6'], true) ? [$client->text('username')] : [])]);
		try {
			if (!ProviderCatalog::known($type)) throw new ProviderError('The Dynamic DNS service provided is not supported.');
			$family = ProviderCatalog::family($type);
			$overIpv4 = ProviderCatalog::updatesOverIpv4($type) || ($client->flag('curl_ipresolve_v4') && ProviderCatalog::custom($type));
			$requestFamily = $overIpv4 ? 4 : $family;
			$request = $this->sources->resolve($document, $client->requestInterface(), $requestFamily);
			if ($request->address === null) throw new ProviderError('Could not determine the request address: ' . $request->error);
			$monitored = $this->sources->resolve($document, $client->interface(), $family);
			if ($monitored->address === null) throw new ProviderError($monitored->error);
			$address = (new PublicAddress($this->client))->detect($document, $monitored, $client->checkIpMode());
			if ($address === null || str_contains($address, ':') !== ($family === 6)) {
				throw new ProviderError('The public IP address could not be determined.');
			}
			$key = $client->stateKey();
			$slot = $family === 6 ? 'ipv6' : 'ipv4';
			$cached = $this->state->get($key)[$slot] ?? null;
			$now = $this->now();
			$days = $client->maxCacheDays();
			// An hour of slack, so a run a few seconds early still counts the day as passed.
			$expired = is_array($cached) && $now - (int)($cached[1] ?? 0) > $days * 86400 - 3600;
			if (!$force && !$expired && is_array($cached) && ($cached[0] ?? null) === $address) {
				$message = "No change in the IP address and $days days have not passed.";
				$this->record($key, ['status' => 'ok', 'message' => $message, 'current' => $address]);
				($this->log)(LOG_INFO, "($name): $message");
				return ['ok' => true, 'message' => $message, 'changed' => false];
			}
			$session = new ProviderSession($this->client,
				new Route($request->address, $requestFamily,
					!ProviderCatalog::custom($type) || $client->flag('curl_ssl_verifypeer'),
					$client->flag('curl_proxy') ? Proxy::configured($document) : null, 120),
				$client->flag('verboselog') ? fn(string $line) => ($this->log)(LOG_INFO, "($name): " . $mask->clean($line)) : null);
			$update = new UpdateRequest($type, $client->text('host'), $client->text('domainname'), $client->text('username'),
				$client->password(), $address, $family, $client->text('ttl'), $client->text('mx'), $client->flag('wildcard'),
				$client->flag('proxied'), $client->text('zoneid'), $client->text('updateurl'), $client->text('resultmatch'), $force || $expired);
			$provider = ProviderCatalog::provider($type);
			$placeholder = ProviderCatalog::placeholder($type);
			if ($placeholder !== null && $update->forced && ($type[0] !== 'p' || is_array($cached))) {
				($this->log)(LOG_INFO, "($name): forced update, the address is first set to $placeholder.");
				$provider->update($update->withAddress($placeholder), $session);
				$this->pause === null ? sleep(10) : ($this->pause)(10);
			}
			$result = $provider->update($update, $session);
			$message = $mask->clean($result->message);
		} catch (ProviderError $error) {
			$message = $mask->clean($error->getMessage());
			$result = UpdateResult::failure($message);
		} catch (Throwable $error) {
			$message = 'The update could not be completed.';
			($this->log)(LOG_ERR, "($name): " . $mask->clean($error::class . ': ' . $error->getMessage()));
			$result = UpdateResult::failure($message);
		}
		$key = $client->stateKey();
		if ($result->ok) {
			$this->record($key, ['status' => 'ok', 'message' => $message, 'current' => $address, $slot => [$address, $this->now()],
				$slot === 'ipv4' ? 'ipv6' : 'ipv4' => null, 'updated' => $this->now()]);
			($this->log)(LOG_INFO, "($name): $message ($address)");
			$this->announce("DynDNS updated the IP address of $name to $address.");
		} else {
			$this->record($key, ['status' => 'fail', 'message' => $message]);
			($this->log)(LOG_ERR, "($name): $message");
		}
		return ['ok' => $result->ok, 'message' => $message, 'changed' => $result->ok];
	}

	/**
	 * Update every enabled client, or those that follow one interface (directly or through a gateway group).
	 * @return int the number of failed clients
	 */
	public function updateAll(DOMDocument $document, ?string $interface = null, bool $force = false): int {
		$failed = 0;
		foreach (DynamicDnsClients::all($document) as $client) {
			if (!$client->enabled() || ($interface !== null && $client->interface() !== $interface)) continue;
			if (!$this->update($document, $client, $force)['ok']) $failed++;
		}
		return $failed;
	}

	/**
	 * Update the clients whose address, gateway group member or gateway state differs from the last look. Run every minute and
	 * after address changes: it covers new leases, links coming up and gateway group failover.
	 * @return list<int> positions of the updated clients
	 */
	public function watch(DOMDocument $document): array {
		$updated = [];
		foreach (DynamicDnsClients::all($document) as $client) {
			if (!$client->enabled()) continue;
			$source = $this->sources->resolve($document, $client->interface(), ProviderCatalog::family($client->type()));
			$signature = ($source->role ?? '') . '|' . ($source->address ?? '');
			$key = $client->stateKey();
			if (($this->state->get($key)['signature'] ?? null) === $signature) continue;
			$this->record($key, ['signature' => $signature]);
			// Without an address there is nothing to send; the next change is picked up.
			if ($source->address === null) continue;
			$this->update($document, $client);
			$updated[] = $client->index;
		}
		return $updated;
	}

	/** @param array<string,mixed> $fields null removes a field */
	private function record(string $key, array $fields): void {
		$now = $this->now();
		$this->state->change($key, static fn(array $entry): array => array_filter($fields + $entry + ['attempted' => $now],
			static fn(mixed $value): bool => $value !== null));
	}

	private function announce(string $message): void {
		try {
			if ($this->notify !== null) ($this->notify)($message);
		} catch (Throwable) {
			($this->log)(LOG_WARNING, 'The Dynamic DNS notification could not be sent.');
		}
	}

	private function now(): int {
		return $this->clock === null ? time() : ($this->clock)();
	}

	/** @return list<string> the parts of a custom update address that look like credentials */
	private static function urlSecrets(string $url): array {
		if ($url === '') return [];
		$parts = parse_url($url);
		if (!is_array($parts)) return [$url];
		$secrets = [$parts['pass'] ?? '', $parts['user'] ?? ''];
		foreach (explode('&', $parts['query'] ?? '') as $pair) {
			[$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
			if (preg_match('/pass|token|key|secret|auth|pwd/i', $name) === 1 || strlen($value) >= 20) $secrets[] = urldecode($value);
		}
		foreach (explode('/', $parts['path'] ?? '') as $segment) {
			if (strlen($segment) >= 20) $secrets[] = $segment;
		}
		return $secrets;
	}
}
