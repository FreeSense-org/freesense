<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use FreeSense\Auth\Accounts\AccountsNotApplied;
use FreeSense\Auth\Accounts\ConfigurationReplacement;
use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\ConfigurationHistory;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\FirstBootProvisioning;
use FreeSense\Firewall\FilterLog\FilterLog;
use FreeSense\Firewall\FilterLog\FilterLogFilter;
use FreeSense\Firewall\Diagnostics\PfInfo;
use FreeSense\Firewall\Diagnostics\StateFilter;
use FreeSense\Firewall\Diagnostics\StateTable;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;

/* Fixed actions of the local physical console. Each mutating action checks its own confirmation. */
final readonly class ConsoleActions {
	private Closure $command;
	private Closure $executable;
	private Closure $fleet;
	private Closure $readStates;

	public function __construct(
		?Closure $command = null,
		?Closure $executable = null,
		?Closure $fleet = null,
		private string $filterLog = '/var/log/filter.log',
		private ?ConfigurationStore $store = null,
		?Closure $readStates = null,
		/** Confirms the default firewall policy after an address change. Returns a console sentence. */
		private ?Closure $baseline = null,
		/** The packet filter facts behind the INFO view. */
		private PfFacts $facts = new SystemInfo(),
		private ?ConfigurationReplacement $replacement = null,
		/** Enables or disables Secure Shell (SecureShellSwitch). */
		private ?Closure $secureShell = null,
		private ConsoleText $text = new ConsoleText(),
	) {
		$this->command = $command ?? CommandOutput::read(...);
		$this->readStates = $readStates ?? static fn(array $query): array => (new StateTable())->read(StateFilter::fromInput($query));
		$this->executable = $executable ?? is_executable(...);
		$this->fleet = $fleet ?? static fn(): ?string => FirstBootProvisioning::status('/cf/conf/freesense');
	}

	public function prompt(int $number): ?string {
		$t = $this->text;
		return match ($number) {
			2 => $t->t('LAN: DHCP or IPv4/prefix. WAN: {dhcp} or {static} (one interface: {gateway} optional). Saved for next startup.',
				['dhcp' => 'wan DEVICE DHCP', 'static' => 'wan DEVICE IPv4/prefix GATEWAY', 'gateway' => 'GATEWAY']),
			5 => $t->t('Type {reboot} to restart, {reroot} to restart FreeBSD without the firmware, or {single} (needs this console) for a maintenance boot.',
				['reboot' => 'REBOOT', 'reroot' => 'REROOT', 'single' => 'SINGLE USER']),
			6 => $t->t('Type {word} to halt the appliance.', ['word' => 'POWER OFF']),
			7 => $t->t('Enter one IPv4 or IPv6 address.'),
			9 => $t->t('Press Enter for connection states, enter a filter, or type {word} for packet filter statistics.', ['word' => 'INFO']),
			11 => $t->t('Type {word} to restart the running web service.', ['word' => 'RESTART GUI']),
			14 => $this->sshConfigured() ? $t->t('Secure Shell is enabled. Type {word} to stop it and disable it at startup.', ['word' => 'DISABLE SSH'])
				: $t->t('Secure Shell is disabled. Type {word} to start it and enable it at startup.', ['word' => 'ENABLE SSH']),
			15 => $this->backupPrompt(),
			16 => $t->t('Type {word} to restart the running PHP-FPM service.', ['word' => 'RESTART PHP-FPM']),
			default => null,
		};
	}

	public function available(int $number): bool {
		return match ($number) {
			0, 1, 8, 17 => true,
			4 => $this->configuration() !== null && ($this->executable)('/sbin/shutdown'),
			13 => $this->configuration() !== null && ($this->executable)('/usr/local/sbin/pkg'),
			14 => $this->configuration() !== null,
			18 => $this->configuration() !== null,
			3 => $this->configuration() !== null && ($this->executable)(ManagementPairing::SERVICE),
			2 => $this->configuration() !== null && class_exists(LanAddress::class),
			5, 6 => ($this->executable)('/sbin/shutdown'),
			7 => ($this->executable)('/sbin/ping') && ($this->executable)('/usr/bin/timeout'),
			9, 12 => ($this->executable)(SystemInfo::HELPER),
			10 => is_file($this->filterLog) && !is_link($this->filterLog),
			11 => ($this->executable)($this->paired() ? ManagementPairing::SERVICE : '/usr/local/etc/rc.d/nginx'),
			15 => $this->backups() !== [],
			16 => ($this->executable)('/usr/local/etc/rc.d/php_fpm'),
			default => false,
		};
	}

	public function run(int $number, string $reply = ''): string {
		ChangeAttribution::beginLocal('console', 'Console menu option ' . $number);
		try {
			return $this->dispatch($number, $reply);
		} finally {
			ChangeAttribution::end();
		}
	}

	private function dispatch(int $number, string $reply): string {
		$t = $this->text;
		return match ($number) {
			2 => $this->address($reply),
			3 => $t->t('Use the physical console to see the WebUI address and certificate fingerprint, restart or disable it, and to enroll, rotate or disable the read-only status credential.'),
			18 => $t->t('Use the physical console to set or reset the administrator password.'),
			4 => $t->t('Use the physical console for a factory reset.'),
			5 => $this->power($reply, true),
			6 => $this->power($reply, false),
			7 => $this->ping($reply),
			9 => $this->pfStatus($reply),
			10 => $this->logTail(),
			11 => $this->restartGui($reply),
			13 => $t->t('Use the console menu to update the system.'),
			14 => $this->ssh($reply),
			15 => $this->restore($reply),
			16 => $this->restart($reply, 'RESTART PHP-FPM', 'php_fpm'),
			17 => ($t->message(($this->fleet)() ?? '')) ?: $t->t('No installer Fleet provisioning receipt is present.'),
			default => $t->t('Choose an available console action.'),
		};
	}

	private function configuration(): ?ConfigurationStore {
		$dir = '/cf/conf/freesense';
		return $this->store ?? (is_dir($dir) ? new ConfigurationStore($dir) : null);
	}

	private function paired(): bool {
		$store = $this->configuration();
		return $store !== null && (LanManagement::fromDocument($store->document()) !== null
			|| \FreeSense\Management\WebUiSettings::resolve($store->document())->wanted());
	}

	private function restartGui(string $reply): string {
		$t = $this->text;
		if ($reply !== 'RESTART GUI') {
			return $t->t('Service restart cancelled.');
		}
		if (!$this->paired()) {
			return $this->restart($reply, 'RESTART GUI', 'nginx');
		}
		if (!(($this->executable)(ManagementPairing::SERVICE))) {
			return $t->t('The paired LAN HTTPS service is unavailable.');
		}
		return ($this->command)([ManagementPairing::SERVICE, 'restart'])->exitCode === 0
			? $t->t('Restarted the paired LAN HTTPS service.') : $t->t('LAN HTTPS restart failed.') . ' ' . $this->webUiReason();
	}

	/** The reason the WebUI is not running, from the management service's own status report. */
	private function webUiReason(): string {
		$report = ($this->command)([ManagementPairing::SERVICE, 'webui-status']);
		return preg_match('/^detail=(.{1,200})$/mD', $report->stdout, $match) === 1 ? $this->text->message($match[1]) : $this->text->t('Review option 3 to see the WebUI status.');
	}

	private function backupPrompt(): ?string {
		$entries = $this->backups();
		if ($entries === []) {
			return null;
		}
		$lines = [$this->text->t('Recent configuration backups (newest first)')];
		foreach ($entries as $id => $date) {
			$lines[] = "$id  $date";
		}
		$lines[] = $this->text->t('Type {word} followed by the exact backup ID. Restored settings apply at next startup.', ['word' => 'RESTORE']);
		return implode("\n", $lines);
	}

	private function backups(): array {
		try {
			return $this->configuration()?->recentBackups() ?? [];
		} catch (\Throwable) {
			return [];
		}
	}

	private function restore(string $reply): string {
		$t = $this->text;
		if (!preg_match('/^RESTORE (cfg-[a-f0-9]{16})$/D', $reply, $match)) {
			return $t->t('Restore requires an exact current backup ID. An authenticated maintenance login can also supply a 1.2 backup to {command}.', ['command' => 'freesense-config restore']);
		}
		$store = $this->configuration();
		if ($store === null) {
			return $t->t('Configuration storage is unavailable.');
		}
		try {
			$warnings = ($this->replacement ?? ConfigurationReplacement::standard($store))->replace(
				static fn(string $current, ConfigurationHistory $history): string => $history->select($current, $match[1]));
		} catch (AccountsNotApplied $failure) {
			return $t->message($failure->getMessage());
		} catch (\Throwable) {
			return $t->t('Restore failed. Check the backup list and configuration history.');
		}
		return $t->t('Configuration restored. Users and passwords changed now. The appliance applies NIC settings immediately and finishes configuration at the next startup.')
			. $this->warnings($warnings);
	}

	/** @param list<string> $warnings */
	private function warnings(array $warnings): string {
		return implode('', array_map(fn(string $warning): string => "\n" . $this->text->t('WARNING: {text}', ['text' => $this->text->message($warning)]), $warnings));
	}

	private function address(string $reply): string {
		$store = $this->configuration();
		if ($store === null || !class_exists(LanAddress::class)) {
			return $this->text->t('LAN address configuration requires an initialized network configuration store.');
		}
		if (preg_match('/^wan\s+(\S+)\s+(\S+)(?:\s+(\S+))?$/iD', trim($reply), $args)) {
			return $this->text->message((new WanAddress($store))->save($args[1], $args[2], $args[3] ?? null)) . $this->defaultPolicy();
		}
		return $this->text->message((new LanAddress($store))->save($reply)) . $this->defaultPolicy();
	}

	private function defaultPolicy(): string {
		if ($this->baseline === null) {
			return '';
		}
		try {
			return ' ' . $this->text->message(($this->baseline)());
		} catch (\Throwable) {
			return ' ' . $this->text->t('The default firewall policy could not be confirmed. Review Administration tools (12).');
		}
	}

	private function power(string $reply, bool $reboot): string {
		$t = $this->text;
		if ($reboot && $reply === 'REROOT') {
			return ($this->command)(['/sbin/reboot', '-r'])->exitCode === 0 ? $t->t('Reroot requested.') : $t->t('Power request failed.');
		}
		if ($reboot && $reply === 'SINGLE USER') {
			if (($this->command)(['/sbin/nextboot', '-o', '-s', '-k', 'kernel'])->exitCode !== 0) {
				return $t->t('The single user boot could not be selected. Nothing was changed.');
			}
			$reply = 'REBOOT';
		}
		if ($reply !== ($reboot ? 'REBOOT' : 'POWER OFF')) {
			return $t->t('Power action cancelled.');
		}
		$this->announce($reboot ? 'The appliance is rebooting now' : 'The appliance is shutting down now');
		$result = ($this->command)(['/sbin/shutdown', $reboot ? '-r' : '-p', 'now']);
		return $result->exitCode === 0 ? ($reboot ? $t->t('Reboot requested.') : $t->t('Poweroff requested.')) : $t->t('Power request failed.');
	}

	/** The pinned "is rebooting now" and "is shutting down now" notices, delivered before the network goes away. Never blocks the action. */
	private function announce(string $subject): void {
		$notice = '/usr/local/sbin/freesense-notice';
		if (!($this->executable)($notice)) {
			return;
		}
		try {
			($this->command)([$notice, 'send', 'info', 'power', $subject]);
			($this->command)([$notice, 'flush']);
		} catch (\Throwable) {
			// A notice that cannot be sent is not a reason to refuse the power action.
		}
	}

	private function ping(string $address): string {
		$t = $this->text;
		if (filter_var($address, FILTER_VALIDATE_IP) === false) {
			return $t->t('Enter a numeric IPv4 or IPv6 address.');
		}
		$family = str_contains($address, ':') ? '-6' : '-4';
		$result = ($this->command)(['/usr/bin/timeout', '-k', '1', '6', '/sbin/ping', $family, '-n', '-c', '3', $address]);
		$output = self::visible($result->stdout);
		return ($result->exitCode === 0 ? $t->t('Ping complete.') : $t->t('Ping failed or timed out.')) . ($output === '' ? '' : "\n" . $output);
	}

	private function pfStatus(string $reply): string {
		$t = $this->text;
		if (!(($this->executable)(SystemInfo::HELPER))) {
			return $t->t('PF status utility is unavailable.');
		}
		if ($reply === 'INFO') {
			try {
				$info = PfInfo::fromStatus($this->facts->pfStatus(), time());
			} catch (\RuntimeException) {
				return $t->t('PF statistics are unavailable on this appliance.');
			}
			return self::visible(PfInfo::text($info['facts'], $info['counters']));
		}
		try {
			$view = ($this->readStates)($reply === '' ? ['limit' => 12] : ['limit' => 12, 'filter' => $reply]);
		} catch (\InvalidArgumentException) {
			return $t->t('Invalid state filter.');
		} catch (\RuntimeException) {
			return $t->t('Connection states are unavailable on this appliance.');
		}
		$lines = [$t->t('Connection states  |  Shown {shown}  |  In table {total}', ['shown' => count($view['rows']), 'total' => $view['total'] ?? $t->t('unknown')])];
		foreach ($view['rows'] as $row) {
			$lines[] = self::visible("{$row['interface']} {$row['protocol']} {$row['source']} -> {$row['destination']}  {$row['state']}");
			if ($row['original_source'] !== null || $row['original_destination'] !== null) {
				$lines[] = '  ' . $t->t('Original') . '  ' . self::visible(($row['original_source'] ?? $row['source']) . ' -> ' . ($row['original_destination'] ?? $row['destination']));
			}
			$lines[] = '  ' . $t->t('Packets in/out {in}/{out}  Bytes in/out {bytes_in}/{bytes_out}',
				['in' => $row['packets_in'], 'out' => $row['packets_out'], 'bytes_in' => $row['bytes_in'], 'bytes_out' => $row['bytes_out']]);
		}
		if ($view['truncated']) {
			$lines[] = $t->t('Partial result. Narrow the filter to see other connections.');
		} elseif ($view['rows'] === []) {
			$lines[] = $t->t('No matching connections.');
		}
		return trim(implode("\n", $lines));
	}

	private function restart(string $reply, string $confirmation, string $service): string {
		$t = $this->text;
		if ($reply !== $confirmation) {
			return $t->t('Service restart cancelled.');
		}
		if (!(($this->executable)('/usr/local/etc/rc.d/' . $service))) {
			return $t->t('The {service} service is not installed.', ['service' => $service]);
		}
		// -f: the restarted daemon must outlive the time limit.
		$argv = ['/usr/bin/timeout', '-f', '-k', '2', '30', '/usr/sbin/service', $service];
		foreach (['enabled', 'status'] as $check) {
			if (($this->command)([...$argv, $check])->exitCode !== 0) {
				return $t->t('The {service} service must be enabled and running to restart it.', ['service' => $service]);
			}
		}
		return ($this->command)([...$argv, 'restart'])->exitCode === 0 ? $t->t('Restarted {service}.', ['service' => $service]) : $t->t('Restart of {service} failed.', ['service' => $service]);
	}

	private function sshConfigured(): bool {
		$store = $this->configuration();
		return $store !== null && (new SecureShellSwitch($store))->enabled();
	}

	private function ssh(string $reply): string {
		$store = $this->configuration();
		if ($store === null) {
			return $this->text->t('Configuration storage is unavailable.');
		}
		if ($reply !== ($this->sshConfigured() ? 'DISABLE SSH' : 'ENABLE SSH')) {
			return $this->text->t('Secure Shell was not changed.');
		}
		return $this->text->message(($this->secureShell ?? (new SecureShellSwitch($store, text: $this->text))->set(...))($reply === 'ENABLE SSH'));
	}

	private function logTail(): string {
		$t = $this->text;
		try {
			$log = new FilterLog($this->filterLog);
			$view = $log->read(FilterLogFilter::fromInput(['limit' => 12]));
		} catch (\RuntimeException) {
			return $t->t('Firewall log unavailable. Check the collector and log file.');
		}
		$lines = [$t->t('Firewall log  |  Newest first  |  Enter 10 to refresh')];
		if ($view['collector']['state'] !== 'running') {
			$lines[] = $t->t('Collector {state}. Showing retained decisions.', ['state' => $view['collector']['state']]);
		}
		foreach ($view['rows'] as $row) {
			$rule = $row['rule'] === null ? '' : '  rule ' . $row['rule'];
			$lines[] = self::visible("{$row['time']}  {$row['action']} {$row['direction']} {$row['interface']} {$row['protocol']}{$rule}");
			$lines[] = self::visible("  {$row['source']} -> {$row['destination']}");
		}
		if ($view['malformed'] > 0) {
			$lines[] = $t->t('Malformed records skipped: {count}', ['count' => $view['malformed']]);
		}
		if ($view['truncated'] || $view['partial']) {
			$lines[] = $t->t('Partial result. Open the Firewall log in the WebUI for filters.');
		} elseif ($view['rows'] === [] && $view['malformed'] === 0) {
			$lines[] = $t->t('No recent firewall decisions.');
		}
		return trim(implode("\n", $lines));
	}

	/** Raw command output and log text: terminal controls and non-ASCII bytes become printable text before display. */
	private static function visible(string $text): string {
		return trim(preg_replace('/[^\x20-\x7E\n]/', '.', substr($text, 0, 8192)) ?? '');
	}
}
