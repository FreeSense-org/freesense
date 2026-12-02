<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ntp;

use Closure;
use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\StepFailure;
use FreeSense\System\TimeServers;
use Throwable;

/**
 * Runs base ntpd (FreeBSD rc.d/ntpd) from the stored NTP settings: writes /var/etc/ntpd.conf, the key and leap-second files and
 * /etc/rc.conf.d/ntpd (ntpd_config, sync on start = 1.2's -g), prepares the GPS and PPS device links, then (re)starts or stops
 * the daemon and reads its state back. Boot runs `render` through rc.d/freesense_ntpd before rc.d/ntpd starts.
 * Paths are below an injectable root and commands go through the injected runner, so tests use a fake host.
 */
final readonly class NtpService {
	public const string RC_FILE = '/etc/rc.conf.d/ntpd';

	/**
	 * @param Closure(list<string>, ?int=): CommandOutput $command
	 * @param ?Closure(): list<string> $serialPorts callout devices present (cuau0, ...)
	 */
	public function __construct(private Closure $command = CommandOutput::read(...), private string $root = '',
		private AtomicTextFile $files = new AtomicTextFile(), private ?Closure $serialPorts = null) {}

	/** @return list<string> */
	public function serialPorts(): array {
		if ($this->serialPorts !== null) return ($this->serialPorts)();
		$ports = [];
		foreach (glob($this->root . '/dev/cua[a-zA-Z][0-9]*') ?: [] as $path) {
			$name = basename($path);
			if (preg_match('/\Acua[a-zA-Z][0-9]{1,2}(?:\.[0-9]{1,2})?\z/', $name) === 1 && !str_ends_with($name, '.init')
				&& !str_ends_with($name, '.lock')) $ports[] = $name;
		}
		sort($ports);
		return $ports;
	}

	/** @return array<string,string> interface role (or lo0) => label, the choices of the Interface field */
	public static function interfaceChoices(DOMDocument $document): array {
		$choices = [];
		foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
			$description = $binding->field('descr');
			$choices[$role] = ($description !== null && trim($description) !== '' ? trim($description) : strtoupper($role)) . ' (' . $binding->device . ')';
		}
		return $choices + ['lo0' => 'Localhost'];
	}

	/** @return array<string,string> */
	private static function devices(DOMDocument $document): array {
		return InterfaceBinding::diagnosticAssignments($document) + ['lo0' => 'lo0'];
	}

	/** Write every file ntpd reads, without touching the daemon. Returns whether NTP is enabled. */
	public function render(DOMDocument $document, ?TimeServers $servers = null): bool {
		$settings = NtpSettings::fromDocument($document);
		if ($servers !== null) $settings = $settings->withServers($servers);
		if (!$settings->enabled) {
			foreach ([NtpConfig::CONFIG, NtpConfig::KEYS] as $path) @unlink($this->root . $path);
			$this->write(self::RC_FILE, "# Managed by FreeSense (Services > NTP).\nntpd_enable=\"NO\"\n");
			return false;
		}
		$config = new NtpConfig($settings);
		$keys = $config->keys();
		$keys === null ? @unlink($this->root . NtpConfig::KEYS) : $this->write(NtpConfig::KEYS, $keys, 0600);
		$leap = $config->leap();
		$leap === null ? @unlink($this->root . NtpConfig::LEAP) : $this->write(NtpConfig::LEAP, $leap);
		if (!is_dir($this->root . NtpConfig::STATS)) @mkdir($this->root . NtpConfig::STATS, 0755, true);
		$gps = $this->prepareGps($settings);
		$pps = $this->link($settings->pps['ppsport'], NtpConfig::PPS_DEVICE);
		$this->write(NtpConfig::CONFIG, $config->render(self::devices($document), $gps, $pps));
		$this->write(self::RC_FILE, "# Managed by FreeSense (Services > NTP).\nntpd_enable=\"YES\"\nntpd_config=\"" . NtpConfig::CONFIG
			. "\"\nntpd_sync_on_start=\"YES\"\n");
		return true;
	}

	/** Bring the daemon in line with the saved settings. The message is safe to show. */
	public function apply(DOMDocument $document, ?TimeServers $servers = null): string {
		if ($this->root === '' && !is_executable('/usr/sbin/ntpd')) {
			$this->render($document, $servers);
			return 'NTP settings saved. The NTP daemon is not installed on this system.';
		}
		$enabled = $this->render($document, $servers);
		$running = $this->running();
		if (!$enabled) {
			if ($running && $this->run(['/usr/sbin/service', 'ntpd', 'onestop'])->exitCode !== 0) throw new StepFailure('The NTP service could not be stopped.');
			return 'NTP is disabled.';
		}
		$verb = $running ? 'onerestart' : 'onestart';
		if ($this->run(['/usr/sbin/service', 'ntpd', $verb], 65536)->exitCode !== 0 || !$this->running()) {
			throw new StepFailure('The NTP service could not be started with the saved settings.');
		}
		return $running ? 'NTP settings applied and the NTP service restarted.' : 'NTP settings applied and the NTP service started.';
	}

	public function running(): bool {
		try {
			return $this->run(['/usr/sbin/service', 'ntpd', 'onestatus'])->exitCode === 0;
		} catch (Throwable) {
			return false;
		}
	}

	private function prepareGps(NtpSettings $settings): bool {
		$gps = $settings->gps;
		$port = $gps['gpsport'] !== '' ? $gps['gpsport'] : $gps['legacyport'];
		if (!$this->link($port, NtpConfig::GPS_DEVICE)) return false;
		$speeds = ['0' => '4800', '16' => '9600', '32' => '19200', '48' => '38400', '64' => '57600', '80' => '115200'];
		// Autoset and Always Auto probe the baud rate in 1.2; this owner starts at 4800 (recorded in planning/ntp.md).
		$baud = $speeds[$gps['gpsspeed']] ?? '4800';
		$device = '/dev/' . $port;
		foreach ([$device, $device . '.init'] as $node) {
			if (is_file($this->root . $node) || file_exists($this->root . $node)) $this->run(['/bin/stty', '-f', $node, 'raw', 'speed', $baud]);
		}
		$init = $gps['gpsport'] === '' ? (string)base64_decode(NmeaCommands::PRESETS['Default']) : $gps['gpsinitcmd'];
		if ($init !== '') {
			$handle = @fopen($this->root . $device, 'wb');
			if ($handle !== false) {
				stream_set_blocking($handle, false);
				@fwrite($handle, $init);
				fclose($handle);
			}
		}
		return true;
	}

	/** Point a fixed device name (/dev/gps0, /dev/pps0) at the selected serial port, as ntpd's refclock drivers expect. */
	private function link(string $port, string $target): bool {
		if ($port === '' || preg_match('/\Acua[a-zA-Z][0-9]{1,2}(?:\.[0-9]{1,2})?\z/', $port) !== 1) return false;
		if (!in_array($port, $this->serialPorts(), true)) return false;
		$path = $this->root . $target;
		if (is_link($path) || file_exists($path)) @unlink($path);
		return @symlink('/dev/' . $port, $path);
	}

	private function write(string $path, string $text, int $mode = 0644): void {
		$full = $this->root . $path;
		if (!is_dir(dirname($full))) @mkdir(dirname($full), 0755, true);
		$this->files->write($full, $text, $mode);
		if ($this->files->read($full,strlen($text)) !== $text) throw new StepFailure('An NTP runtime file differs from its saved settings.');
	}

	private function run(array $argv, int $limit = 4096): CommandOutput {
		return ($this->command)($argv, $limit);
	}
}
