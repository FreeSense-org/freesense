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
		private Closure $apply, private Closure $service, private Closure $now = time(...), private ConsoleText $text = new ConsoleText()) {}

	public static function forStore(ConfigurationStore $store, ConsoleText $text = new ConsoleText()): self {
		$change = ManagementChange::forStore($store);
		return new self($store, $change->review(...), $change->apply(...), static function (string ...$args): string {
			$result = CommandOutput::read([self::SERVICE, ...$args], 4096);
			if ($result->exitCode !== 0) {
				throw new RuntimeException('Management service command failed.');
			}
			return trim($result->stdout);
		}, text: $text);
	}

	public function open(Closure $ask, Closure $askHidden): string {
		$t = $this->text;
		$doc = $this->store->document();
		$current = LanManagement::fromDocument($doc);
		$prompt = $current === null ? $t->t('LAN HTTPS is disabled. Type {enable} to pair a read-only browser, {reconcile} to finish disabling it, or {webui} for the WebUI.',
				['enable' => 'ENABLE', 'reconcile' => 'RECONCILE', 'webui' => 'WEBUI'])
			: $this->describe($current) . "\n" . $t->t('Type {rotate}, {disable} or {reconcile}, or {webui} for the WebUI.',
				['rotate' => 'ROTATE', 'disable' => 'DISABLE', 'reconcile' => 'RECONCILE', 'webui' => 'WEBUI']);
		$action = $ask($prompt . ' ' . $t->t('An empty line cancels.'));
		if ($action === 'WEBUI') {
			return (new WebUiConsole($this->store, $this->review, $this->apply, $this->service, text: $t))->handle($ask);
		}
		$keys = new ConsoleEnrollment($this->store, $this->now);
		if (($action === 'DISABLE' && $current !== null) || ($action === 'RECONCILE' && $current === null)) {
			return $this->disable($ask, $current, $keys);
		}
		$enable = $action === 'ENABLE' && $current === null;
		if (!$enable && ($current === null || !in_array($action, ['ROTATE', 'RECONCILE'], true))) {
			return $t->t('Pairing cancelled.');
		}
		try {
			$baseline = ($this->review)();
			[$device, $address, $prefix] = LanManagement::binding($doc);
			$current?->requireBinding($doc);
			$client = $enable ? (string)$ask($t->t('Enter one permitted LAN IPv4 client or aligned LAN subnet.')) : $current->client;
			$value = $enable ? $ask($t->t('Enter the HTTPS TCP port. Press Enter for 443.')) : (string)$current->port;
			$value = $value === '' ? '443' : $value;
			if (!is_string($value) || !preg_match('/\A[1-9][0-9]{0,4}\z/', $value)) {
				return $t->t('Invalid HTTPS port. Pairing cancelled.');
			}
			LanManagement::validateNetwork($device, $address, $prefix, $client, (int)$value);
			$web = \FreeSense\Management\WebUiSettings::resolve($doc);
			if ($web->active() && (int)$value !== $web->port) {
				return $t->t('The WebUI is enabled on port {port}. Pair on that port, or disable the WebUI first.', ['port' => $web->port]);
			}
			$fingerprint = ($this->service)('certificate', $address);
			if (!preg_match('/\A[a-f0-9]{64}\z/', $fingerprint) || ($current !== null && !hash_equals($current->fingerprint, $fingerprint))) {
				return $t->t('The TLS certificate does not match the approval. Review the certificate on the physical appliance.');
			}
			$next = $current;
			if ($action !== 'RECONCILE') {
				$public = $askHidden($t->t('Paste the key ID and verifier from the offline FreeSense pairing helper. Input is hidden.'));
				if (!is_string($public) || !preg_match('/\A([a-f0-9]{12}) ([a-f0-9]{64})\z/', $public, $fields)) {
					return $t->t('Invalid pairing details. Generate a fresh key on your peer and paste only its console details.');
				}
				$next = LanManagement::propose($doc, $client, (int)$value, $fields[1], $fingerprint, ($this->now)() + 86400);
			}
			if (!$this->confirmed($ask, $action, $next, $baseline)) {
				return $t->t('Pairing cancelled.');
			}
			if ($action === 'ROTATE') {
				$keys->rotate($current, $next->keyId, $fields[2], $next->expires);
				return $t->t('Status key rotated. The previous key is revoked.');
			}
			if ($enable) {
				$keys->enroll($next, $fields[2]);
			}
		} catch (InvalidArgumentException|\DomainException $e) {
			return $t->message($e->getMessage());
		} catch (Throwable) {
			return $t->t('Could not review the approved firewall, static LAN and certificate. Check local configuration.');
		}
		try {
			($this->apply)($baseline, $next);
			($this->service)('start');
		} catch (Throwable) {
			return $t->t('Pairing is saved. Check the firewall and service, then use {word} to retry.', ['word' => 'RECONCILE']);
		}
		return $t->t('LAN HTTPS is ready at https://{address}:{port}/. Compare the certificate fingerprint on your peer.', ['address' => $next->address, 'port' => $next->port]);
	}

	private function disable(Closure $ask, ?LanManagement $current, ConsoleEnrollment $keys): string {
		$t = $this->text;
		try {
			$baseline = ($this->review)();
		} catch (Throwable) {
			$baseline = null;
		}
		if (!$this->confirmed($ask, 'DISABLE', $current, $baseline)) {
			return $t->t('Pairing cancelled.');
		}
		if ($current !== null) {
			$keys->revoke($current);
		}
		try {
			$this->store->withLockedDocument(function (DOMDocument $doc) use ($t): void {
				if (LanManagement::fromDocument($doc) !== null) {
					throw new DomainException($t->t('The LAN pairing changed. Reopen the physical console action.'));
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
			$permit = $t->t('Firewall permit removed.');
		} catch (Throwable) {
			$permit = $t->t('Review the active firewall, then use {word} to remove its management permit.', ['word' => 'RECONCILE']);
		}
		$kept = '';
		if (\FreeSense\Management\WebUiSettings::resolve($this->store->document())->wanted()) {
			try {
				($this->service)('start');
				$kept = ' ' . $t->t('The WebUI keeps running.');
			} catch (Throwable) {
				$kept = ' ' . $t->t('Restart the WebUI from option 3, {word}.', ['word' => 'WEBUI']);
			}
		}
		return $t->t('Pairing disabled.') . ' ' . (isset($stopFailed) ? $t->t('Service stop failed. Use {word} to retry.', ['word' => 'RECONCILE']) . ' ' : $t->t('HTTPS service stopped.') . ' ') . $permit . $kept;
	}

	private function describe(LanManagement $endpoint): string {
		$t = $this->text;
		return $t->t('LAN HTTPS on {device} at {address}:{port}', ['device' => $endpoint->device, 'address' => $endpoint->address, 'port' => $endpoint->port])
			. "\n" . $t->t('Permitted client') . '  ' . $endpoint->client
			. "\n" . $t->t('Certificate SHA-256') . '  ' . $endpoint->fingerprint . "\n" . $t->t('Status key expires') . '  ' . gmdate('Y-m-d H:i:s \U\T\C', $endpoint->expires);
	}

	private function confirmed(Closure $ask, string $action, ?LanManagement $endpoint, ?string $baseline): bool {
		$t = $this->text;
		$confirmation = "$action LAN HTTPS";
		return $ask(($endpoint ? $this->describe($endpoint) : $t->t('LAN HTTPS is disabled.')) . "\n" . $t->t('Firewall baseline') . '  '
			. ($baseline === null ? $t->t('unavailable') : $t->message($baseline)) . "\n" . $t->t('Type {word} to confirm.', ['word' => $confirmation])) === $confirmation;
	}
}
