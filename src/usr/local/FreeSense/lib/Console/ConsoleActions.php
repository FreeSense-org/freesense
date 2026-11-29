<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use FreeSense\Auth\Accounts\AccountsNotApplied;
use FreeSense\Auth\Accounts\ConfigurationReplacement;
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
	) {
		$this->command = $command ?? CommandOutput::read(...);
		$this->readStates = $readStates ?? static fn(array $query): array => (new StateTable())->read(StateFilter::fromInput($query));
		$this->executable = $executable ?? is_executable(...);
		$this->fleet = $fleet ?? static fn(): ?string => FirstBootProvisioning::status('/cf/conf/freesense');
	}

	public function prompt(int $number): ?string {
		return match ($number) {
			2 => 'LAN: DHCP or IPv4/prefix. WAN: wan DEVICE DHCP or wan DEVICE IPv4/prefix GATEWAY (one interface: GATEWAY optional). Saved for next startup.',
			5 => "Type REBOOT to restart, REROOT to restart FreeBSD without the firmware, or SINGLE USER\n(needs this console) for a maintenance boot.",
			6 => 'Type POWER OFF to halt the appliance.',
			7 => 'Enter one IPv4 or IPv6 address.',
			9 => 'Press Enter for connection states, enter a filter, or type INFO for packet filter statistics.',
			11 => 'Type RESTART GUI to restart the running web service.',
			14 => $this->sshConfigured() ? 'Secure Shell is enabled. Type DISABLE SSH to stop it and disable it at startup.'
				: 'Secure Shell is disabled. Type ENABLE SSH to start it and enable it at startup.',
			15 => $this->backupPrompt(),
			16 => 'Type RESTART PHP-FPM to restart the running PHP-FPM service.',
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
		return match ($number) {
			2 => $this->address($reply),
			3 => 'Use the physical console to see the WebUI address and certificate fingerprint, restart or disable it, and to enroll, rotate or disable the read-only status credential.',
			18 => 'Use the physical console to set or reset the administrator password.',
			4 => 'Use the physical console for a factory reset.',
			5 => $this->power($reply, true),
			6 => $this->power($reply, false),
			7 => $this->ping($reply),
			9 => $this->pfStatus($reply),
			10 => $this->logTail(),
			11 => $this->restartGui($reply),
			13 => 'Use the console menu to update the system.',
			14 => $this->ssh($reply),
			15 => $this->restore($reply),
			16 => $this->restart($reply, 'RESTART PHP-FPM', 'php_fpm'),
			17 => ($this->fleet)() ?? 'No installer Fleet provisioning receipt is present.',
			default => 'Choose an available console action.',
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
		if ($reply !== 'RESTART GUI') {
			return 'Service restart cancelled.';
		}
		if (!$this->paired()) {
			return $this->restart($reply, 'RESTART GUI', 'nginx');
		}
		if (!(($this->executable)(ManagementPairing::SERVICE))) {
			return 'The paired LAN HTTPS service is unavailable.';
		}
		return ($this->command)([ManagementPairing::SERVICE, 'restart'])->exitCode === 0
			? 'Restarted the paired LAN HTTPS service.' : 'LAN HTTPS restart failed. ' . $this->webUiReason();
	}

	/** The reason the WebUI is not running, from the management service's own status report. */
	private function webUiReason(): string {
		$report = ($this->command)([ManagementPairing::SERVICE, 'webui-status']);
		return preg_match('/^detail=(.{1,200})$/mD', $report->stdout, $match) === 1 ? $match[1] : 'Review option 3 to see the WebUI status.';
	}

	private function backupPrompt(): ?string {
		$entries = $this->backups();
		if ($entries === []) {
			return null;
		}
		$lines = ['Recent configuration backups (newest first)'];
		foreach ($entries as $id => $date) {
			$lines[] = "$id  $date";
		}
		$lines[] = 'Type RESTORE followed by the exact backup ID. Restored settings apply at next startup.';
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
		if (!preg_match('/^RESTORE (cfg-[a-f0-9]{16})$/D', $reply, $match)) {
			return 'Restore requires an exact current backup ID. An authenticated maintenance login can also supply a 1.2 backup to freesense-config restore.';
		}
		$store = $this->configuration();
		if ($store === null) {
			return 'Configuration storage is unavailable.';
		}
		try {
			$warnings = ($this->replacement ?? ConfigurationReplacement::standard($store))->replace(
				static fn(string $current, ConfigurationHistory $history): string => $history->select($current, $match[1]));
		} catch (AccountsNotApplied $failure) {
			return $failure->getMessage();
		} catch (\Throwable) {
			return 'Restore failed. Check the backup list and configuration history.';
		}
		return 'Configuration restored. Users and passwords changed now; other settings apply at next startup.'
			. implode('', array_map(static fn(string $warning): string => "\nWARNING: " . $warning, $warnings));
	}

	private function address(string $reply): string {
		$store = $this->configuration();
		if ($store === null || !class_exists(LanAddress::class)) {
			return 'LAN address configuration requires an initialized network configuration store.';
		}
		if (preg_match('/^wan\s+(\S+)\s+(\S+)(?:\s+(\S+))?$/iD', trim($reply), $args)) {
			return (new WanAddress($store))->save($args[1], $args[2], $args[3] ?? null) . $this->defaultPolicy();
		}
		return (new LanAddress($store))->save($reply) . $this->defaultPolicy();
	}

	private function defaultPolicy(): string {
		if ($this->baseline === null) {
			return '';
		}
		try {
			return ' ' . ($this->baseline)();
		} catch (\Throwable) {
			return ' The default firewall policy could not be confirmed. Review Administration tools (12).';
		}
	}

	private function power(string $reply, bool $reboot): string {
		if ($reboot && $reply === 'REROOT') {
			return ($this->command)(['/sbin/reboot', '-r'])->exitCode === 0 ? 'Reroot requested.' : 'Power request failed.';
		}
		if ($reboot && $reply === 'SINGLE USER') {
			if (($this->command)(['/sbin/nextboot', '-o', '-s', '-k', 'kernel'])->exitCode !== 0) {
				return 'The single user boot could not be selected. Nothing was changed.';
			}
			$reply = 'REBOOT';
		}
		if ($reply !== ($reboot ? 'REBOOT' : 'POWER OFF')) {
			return 'Power action cancelled.';
		}
		$result = ($this->command)(['/sbin/shutdown', $reboot ? '-r' : '-p', 'now']);
		return $result->exitCode === 0 ? ($reboot ? 'Reboot requested.' : 'Poweroff requested.') : 'Power request failed.';
	}

	private function ping(string $address): string {
		if (filter_var($address, FILTER_VALIDATE_IP) === false) {
			return 'Enter a numeric IPv4 or IPv6 address.';
		}
		$family = str_contains($address, ':') ? '-6' : '-4';
		$result = ($this->command)(['/usr/bin/timeout', '-k', '1', '6', '/sbin/ping', $family, '-n', '-c', '3', $address]);
		$output = self::visible($result->stdout);
		return ($result->exitCode === 0 ? 'Ping complete.' : 'Ping failed or timed out.') . ($output === '' ? '' : "\n" . $output);
	}

	private function pfStatus(string $reply): string {
		if (!(($this->executable)(SystemInfo::HELPER))) {
			return 'PF status utility is unavailable.';
		}
		if ($reply === 'INFO') {
			try {
				$info = PfInfo::fromStatus($this->facts->pfStatus(), time());
			} catch (\RuntimeException) {
				return 'PF statistics are unavailable on this appliance.';
			}
			return self::visible(PfInfo::text($info['facts'], $info['counters']));
		}
		try {
			$view = ($this->readStates)($reply === '' ? ['limit' => 12] : ['limit' => 12, 'filter' => $reply]);
		} catch (\InvalidArgumentException) {
			return 'Invalid state filter.';
		} catch (\RuntimeException) {
			return 'Connection states are unavailable on this appliance.';
		}
		$lines = ['Connection states  |  Shown ' . count($view['rows']) . '  |  In table ' . ($view['total'] ?? 'unknown')];
		foreach ($view['rows'] as $row) {
			$lines[] = "{$row['interface']} {$row['protocol']} {$row['source']} -> {$row['destination']}  {$row['state']}";
			if ($row['original_source'] !== null || $row['original_destination'] !== null) {
				$lines[] = '  Original  ' . ($row['original_source'] ?? $row['source']) . ' -> ' . ($row['original_destination'] ?? $row['destination']);
			}
			$lines[] = "  Packets in/out {$row['packets_in']}/{$row['packets_out']}  Bytes in/out {$row['bytes_in']}/{$row['bytes_out']}";
		}
		if ($view['truncated']) {
			$lines[] = 'Partial result. Narrow the filter to see other connections.';
		} elseif ($view['rows'] === []) {
			$lines[] = 'No matching connections.';
		}
		return self::visible(implode("\n", $lines));
	}

	private function restart(string $reply, string $confirmation, string $service): string {
		if ($reply !== $confirmation) {
			return 'Service restart cancelled.';
		}
		if (!(($this->executable)('/usr/local/etc/rc.d/' . $service))) {
			return "The $service service is not installed.";
		}
		$argv = ['/usr/bin/timeout', '-k', '2', '30', '/usr/sbin/service', $service];
		foreach (['enabled', 'status'] as $check) {
			if (($this->command)([...$argv, $check])->exitCode !== 0) {
				return "The $service service must be enabled and running to restart it.";
			}
		}
		return ($this->command)([...$argv, 'restart'])->exitCode === 0 ? "Restarted $service." : "Restart of $service failed.";
	}

	private function sshConfigured(): bool {
		$store = $this->configuration();
		return $store !== null && (new SecureShellSwitch($store))->enabled();
	}

	private function ssh(string $reply): string {
		$store = $this->configuration();
		if ($store === null) {
			return 'Configuration storage is unavailable.';
		}
		if ($reply !== ($this->sshConfigured() ? 'DISABLE SSH' : 'ENABLE SSH')) {
			return 'Secure Shell was not changed.';
		}
		return ($this->secureShell ?? (new SecureShellSwitch($store))->set(...))($reply === 'ENABLE SSH');
	}

	private function logTail(): string {
		try {
			$log = new FilterLog($this->filterLog);
			$view = $log->read(FilterLogFilter::fromInput(['limit' => 12]));
		} catch (\RuntimeException) {
			return 'Firewall log unavailable. Check the collector and log file.';
		}
		$lines = ['Firewall log  |  Newest first  |  Enter 10 to refresh'];
		if ($view['collector']['state'] !== 'running') {
			$lines[] = 'Collector ' . $view['collector']['state'] . '. Showing retained decisions.';
		}
		foreach ($view['rows'] as $row) {
			$rule = $row['rule'] === null ? '' : '  rule ' . $row['rule'];
			$lines[] = "{$row['time']}  {$row['action']} {$row['direction']} {$row['interface']} {$row['protocol']}{$rule}";
			$lines[] = "  {$row['source']} -> {$row['destination']}";
		}
		if ($view['malformed'] > 0) {
			$lines[] = 'Malformed records skipped: ' . $view['malformed'];
		}
		if ($view['truncated'] || $view['partial']) {
			$lines[] = 'Partial result. Open the Firewall log in the WebUI for filters.';
		} elseif ($view['rows'] === [] && $view['malformed'] === 0) {
			$lines[] = 'No recent firewall decisions.';
		}
		return self::visible(implode("\n", $lines));
	}

	private static function visible(string $text): string {
		// Map terminal controls and non-ASCII bytes to printable text before display.
		return trim(preg_replace('/[^\x20-\x7E\n]/', '.', substr($text, 0, 8192)) ?? '');
	}
}

