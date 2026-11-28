<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Management\WebUiLifecycle;
use Throwable;

/** Option 3, `WEBUI`: show the WebUI status and its certificate fingerprint; enable, restart or disable it. */
final readonly class WebUiConsole {
	private WebUiLifecycle $lifecycle;

	/** @param Closure(string ...): string $service The management service command runner of ManagementPairing. */
	public function __construct(ConfigurationStore $store, Closure $review, Closure $apply, private Closure $service, ?Closure $confirmed = null) {
		$this->lifecycle = new WebUiLifecycle($store, $review, $apply, $confirmed ?? static fn (): ?array => null);
	}

	public function handle(Closure $ask): string {
		$choice = $ask($this->status() . "\nType ENABLE, RESTART or DISABLE to change the WebUI. An empty line cancels.");
		if ($choice === 'RESTART') {
			return $this->run('restart', 'WebUI restarted. Compare the certificate fingerprint on your computer.');
		}
		if (in_array($choice, ['ENABLE', 'DISABLE'], true)) {
			$phrase = $choice . ' LAN WEBUI';
			if ($ask("Type $phrase to confirm.") !== $phrase) {
				return 'WebUI change cancelled.';
			}
			$report = $choice === 'ENABLE' ? $this->lifecycle->enable(null) : $this->lifecycle->disable();
			// A restart reconfigures the listener for what remains approved, and stops it when nothing is.
			return $report . ' ' . $this->run('restart', $choice === 'ENABLE' ? 'HTTPS service started.' : 'HTTPS service updated.');
		}
		return 'WebUI unchanged.';
	}

	public function status(): string {
		try {
			$lines = [];
			foreach (explode("\n", ($this->service)('webui-status')) as $line) {
				[$key, $value] = array_pad(explode('=', $line, 2), 2, '');
				$lines[$key] = $value;
			}
		} catch (Throwable) {
			return 'WebUI status is unavailable. Check local configuration.';
		}
		$text = ['WebUI  ' . ($lines['detail'] ?? 'unknown')];
		if (($lines['url'] ?? '') !== '') {
			$text[] = 'Address  ' . $lines['url'];
			$text[] = 'Certificate SHA-256  ' . (($lines['fingerprint'] ?? '') !== '' ? $lines['fingerprint'] : 'created at first start');
			$text[] = 'Service  ' . (($lines['running'] ?? 'no') === 'yes' ? 'running' : 'stopped')
				. '  |  Firewall permit  ' . match ($lines['permit'] ?? 'unknown') {
					'confirmed' => 'confirmed', 'unconfirmed' => 'not confirmed (review and confirm the firewall policy)', default => 'unknown' };
		}
		return implode("\n", $text);
	}

	private function run(string $verb, string $success): string {
		try {
			($this->service)($verb);
		} catch (Throwable) {
			return 'The service command failed. Review the status above, then try again.';
		}
		return $success;
	}
}
