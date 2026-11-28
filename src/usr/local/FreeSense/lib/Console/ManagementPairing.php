<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ConsoleEnrollment;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ManagementChange;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Review a single LAN endpoint and status credential on the physical console. */
final readonly class ManagementPairing {
	public const string SERVICE = '/usr/local/sbin/freesense-management-service';

	public function __construct(private ConfigurationStore $store, private Closure $review,
		private Closure $apply, private Closure $service, private Closure $now = time(...)) {}

	public static function forStore(ConfigurationStore $store): self {
		$change = ManagementChange::forStore($store);
		return new self($store, $change->review(...), $change->apply(...), static function (string ...$args): string {
			$result = CommandOutput::read([self::SERVICE, ...$args], 4096);
			if ($result->exitCode !== 0) {
				throw new RuntimeException('Management service command failed.');
			}
			return trim($result->stdout);
		});
	}

	public function open(Closure $ask, Closure $askHidden): string {
		$doc = $this->store->document();
		$current = LanManagement::fromDocument($doc);
		$prompt = $current === null ? 'LAN HTTPS is disabled. Type ENABLE to pair a read-only browser, RECONCILE to finish disabling it, or WEBUI for the WebUI.'
			: self::describe($current) . "\nType ROTATE, DISABLE or RECONCILE, or WEBUI for the WebUI.";
		$action = $ask($prompt . ' An empty line cancels.');
		if ($action === 'WEBUI') {
			return (new WebUiConsole($this->store, $this->review, $this->apply, $this->service))->handle($ask);
		}
		$keys = new ConsoleEnrollment($this->store, $this->now);
		if (($action === 'DISABLE' && $current !== null) || ($action === 'RECONCILE' && $current === null)) {
			return $this->disable($ask, $current, $keys);
		}
		$enable = $action === 'ENABLE' && $current === null;
		if (!$enable && ($current === null || !in_array($action, ['ROTATE', 'RECONCILE'], true))) {
			return 'Pairing cancelled.';
		}
		try {
			$baseline = ($this->review)();
			[$device, $address, $prefix] = LanManagement::binding($doc);
			$current?->requireBinding($doc);
			$client = $enable ? (string)$ask('Enter one permitted LAN IPv4 client or aligned LAN subnet.') : $current->client;
			$value = $enable ? $ask('Enter the HTTPS TCP port. Press Enter for 443.') : (string)$current->port;
			$value = $value === '' ? '443' : $value;
			if (!is_string($value) || !preg_match('/\A[1-9][0-9]{0,4}\z/', $value)) {
				return 'Invalid HTTPS port. Pairing cancelled.';
			}
			LanManagement::validateNetwork($device, $address, $prefix, $client, (int)$value);
			$web = \FreeSense\Management\WebUiSettings::resolve($doc);
			if ($web->active() && (int)$value !== $web->port) {
				return 'The WebUI is enabled on port ' . $web->port . '. Pair on that port, or disable the WebUI first.';
			}
			$fingerprint = ($this->service)('certificate', $address);
			if (!preg_match('/\A[a-f0-9]{64}\z/', $fingerprint) || ($current !== null && !hash_equals($current->fingerprint, $fingerprint))) {
				return 'The TLS certificate does not match the approval. Review the certificate on the physical appliance.';
			}
			$next = $current;
			if ($action !== 'RECONCILE') {
				$public = $askHidden('Paste the key ID and verifier from the offline FreeSense pairing helper. Input is hidden.');
				if (!is_string($public) || !preg_match('/\A([a-f0-9]{12}) ([a-f0-9]{64})\z/', $public, $fields)) {
					return 'Invalid pairing details. Generate a fresh key on your peer and paste only its console details.';
				}
				$next = LanManagement::propose($doc, $client, (int)$value, $fields[1], $fingerprint, ($this->now)() + 86400);
			}
			if (!self::confirmed($ask, $action, $next, $baseline)) {
				return 'Pairing cancelled.';
			}
			if ($action === 'ROTATE') {
				$keys->rotate($current, $next->keyId, $fields[2], $next->expires);
				return 'Status key rotated. The previous key is revoked.';
			}
			if ($enable) {
				$keys->enroll($next, $fields[2]);
			}
		} catch (InvalidArgumentException|\DomainException $e) {
			return $e->getMessage();
		} catch (Throwable) {
			return 'Could not review the approved firewall, static LAN and certificate. Check local configuration.';
		}
		try {
			($this->apply)($baseline, $next);
			($this->service)('start');
		} catch (Throwable) {
			return 'Pairing is saved. Check the firewall and service, then use RECONCILE to retry.';
		}
		return 'LAN HTTPS is ready at https://' . $next->address . ':' . $next->port . '/. Compare the certificate fingerprint on your peer.';
	}

	private function disable(Closure $ask, ?LanManagement $current, ConsoleEnrollment $keys): string {
		try {
			$baseline = ($this->review)();
		} catch (Throwable) {
			$baseline = null;
		}
		if (!self::confirmed($ask, 'DISABLE', $current, $baseline)) {
			return 'Pairing cancelled.';
		}
		if ($current !== null) {
			$keys->revoke($current);
		}
		try {
			$this->store->withLockedDocument(function (DOMDocument $doc): void {
				if (LanManagement::fromDocument($doc) !== null) {
					throw new DomainException('The LAN pairing changed. Reopen the physical console action.');
				}
				// Stop takes only the service lock. Keep a concurrent physical enrollment from racing shutdown.
				($this->service)('stop');
			});
		} catch (DomainException $e) {
			return $e->getMessage();
		} catch (Throwable) {
			$stopFailed = true;
		}
		try {
			if ($baseline === null) {
				throw new RuntimeException();
			}
			($this->apply)($baseline, null);
			$permit = 'Firewall permit removed.';
		} catch (Throwable) {
			$permit = 'Review the active firewall, then use RECONCILE to remove its management permit.';
		}
		$kept = '';
		if (\FreeSense\Management\WebUiSettings::resolve($this->store->document())->wanted()) {
			try {
				($this->service)('start');
				$kept = ' The WebUI keeps running.';
			} catch (Throwable) {
				$kept = ' Restart the WebUI from option 3, WEBUI.';
			}
		}
		return 'Pairing disabled. ' . (isset($stopFailed) ? 'Service stop failed. Use RECONCILE to retry. ' : 'HTTPS service stopped. ') . $permit . $kept;
	}

	private static function describe(LanManagement $endpoint): string {
		return "LAN HTTPS on {$endpoint->device} at {$endpoint->address}:{$endpoint->port}\nPermitted client  {$endpoint->client}"
			. "\nCertificate SHA-256  {$endpoint->fingerprint}\nStatus key expires  " . gmdate('Y-m-d H:i:s \U\T\C', $endpoint->expires);
	}

	private static function confirmed(Closure $ask, string $action, ?LanManagement $endpoint, ?string $baseline): bool {
		$confirmation = "$action LAN HTTPS";
		return $ask(($endpoint ? self::describe($endpoint) : 'LAN HTTPS is disabled.') . "\nFirewall baseline  "
			. ($baseline ?? 'unavailable') . "\nType $confirmation to confirm.") === $confirmation;
	}
}
