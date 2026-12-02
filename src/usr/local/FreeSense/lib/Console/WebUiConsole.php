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
	public function __construct(ConfigurationStore $store, Closure $review, Closure $apply, private Closure $service, ?Closure $confirmed = null,
		private ConsoleText $text = new ConsoleText()) {
		$this->lifecycle = new WebUiLifecycle($store, $review, $apply, $confirmed ?? static fn (): ?array => null);
	}

	public function handle(Closure $ask): string {
		$t = $this->text;
		$choice = $ask($this->status() . "\n" . $t->t('Type {enable}, {restart} or {disable} to change the WebUI. An empty line cancels.', ['enable' => 'ENABLE', 'restart' => 'RESTART', 'disable' => 'DISABLE']));
		if ($choice === 'RESTART') {
			return $this->run('restart', $t->t('WebUI restarted. Compare the certificate fingerprint on your computer.'));
		}
		if (in_array($choice, ['ENABLE', 'DISABLE'], true)) {
			$phrase = $choice . ' LAN WEBUI';
			if ($ask($t->t('Type {word} to confirm.', ['word' => $phrase])) !== $phrase) {
				return $t->t('WebUI change cancelled.');
			}
			$report = $choice === 'ENABLE' ? $this->lifecycle->enable(null) : $this->lifecycle->disable();
			// A restart reconfigures the listener for what remains approved, and stops it when nothing is.
			return $t->message($report) . ' ' . $this->run('restart', $choice === 'ENABLE' ? $t->t('HTTPS service started.') : $t->t('HTTPS service updated.'));
		}
		return $t->t('WebUI unchanged.');
	}

	public function status(): string {
		$t = $this->text;
		try {
			$lines = [];
			foreach (explode("\n", ($this->service)('webui-status')) as $line) {
				[$key, $value] = array_pad(explode('=', $line, 2), 2, '');
				$lines[$key] = $value;
			}
		} catch (Throwable) {
			return $t->t('WebUI status is unavailable. Check local configuration.');
		}
		$text = [$t->t('WebUI') . '  ' . $t->message($lines['detail'] ?? $t->t('unknown'))];
		if (($lines['url'] ?? '') !== '') {
			$text[] = $t->t('Address') . '  ' . $lines['url'];
			$text[] = $t->t('Certificate SHA-256') . '  ' . (($lines['fingerprint'] ?? '') !== '' ? $lines['fingerprint'] : $t->t('created at first start'));
			$text[] = $t->t('Service') . '  ' . (($lines['running'] ?? 'no') === 'yes' ? $t->t('running') : $t->t('stopped'))
				. '  |  ' . $t->t('Firewall permit') . '  ' . match ($lines['permit'] ?? 'unknown') {
					'confirmed' => $t->t('confirmed'), 'unconfirmed' => $t->t('not confirmed (review and confirm the firewall policy)'), default => $t->t('unknown') };
		}
		return implode("\n", $text);
	}

	private function run(string $verb, string $success): string {
		try {
			($this->service)($verb);
		} catch (Throwable) {
			return $this->text->t('The service command failed. Review the status above, then try again.');
		}
		return $success;
	}
}
