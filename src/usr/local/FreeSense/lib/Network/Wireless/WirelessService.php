<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\WirelessKind;
use FreeSense\System\CommandOutput;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use Throwable;

/**
 * Puts the saved wireless settings of every enabled wireless interface on its net80211 clone: regulatory settings, antenna and
 * distance tuning, the ifconfig settings and then hostapd (access point with WPA) or wpa_supplicant (client with WPA). The
 * clone itself is built by DeviceService. Files and process ids live in a private directory of /var/run, so a reboot starts
 * from nothing and `boot` writes everything again; an `apply` leaves an interface alone whose plan did not change.
 */
final readonly class WirelessService {
	public const string DIRECTORY = '/var/run/freesense-wireless';
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;
	/** @var Closure(int): void */
	private Closure $sleep;

	/**
	 * @param ?Closure(list<string>): CommandOutput $command
	 * @param ?Closure(int): void $sleep
	 * @param array{hostapd:string,wpa_supplicant:string} $programs
	 */
	public function __construct(?Closure $command = null, private string $directory = self::DIRECTORY, ?Closure $sleep = null,
		private array $programs = ['hostapd' => '/usr/sbin/hostapd', 'wpa_supplicant' => '/usr/sbin/wpa_supplicant']) {
		$this->command = $command ?? CommandOutput::read(...);
		$this->sleep = $sleep ?? static function (int $seconds): void {
			sleep($seconds);
		};
	}

	/**
	 * @param ?list<string> $only devices to configure; null: every wireless interface
	 * @param bool $force configure also an interface whose plan did not change (the start of the system)
	 * @return array{applied: list<string>, notes: list<string>, failed: array<string,string>}
	 */
	public function apply(DOMDocument $doc, ?array $only = null, bool $force = false): array {
		$state = new PrivateServiceState($this->directory);
		return $state->exclusive(fn(): array => $this->run($doc, $only, $force));
	}

	/** @return list<array{role:string,device:string,element:DOMElement}> enabled interfaces that carry a wireless network */
	public static function interfaces(DOMDocument $doc): array {
		$found = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*[enable]') as $element) {
			if ($element instanceof DOMElement && WirelessSettings::isWireless($doc, $element)) {
				$found[] = ['role' => $element->tagName, 'device' => WirelessSettings::deviceOf($element), 'element' => $element];
			}
		}
		return $found;
	}

	private function run(DOMDocument $doc, ?array $only, bool $force): array {
		$file = $this->directory . '/plans.json';
		$bytes = PrivateFile::read($file, 1048576);
		$plans = $bytes === null ? [] : (json_decode($bytes, true, 8) ?: []);
		$applied = $failed = $notes = [];
		foreach (self::interfaces($doc) as $interface) {
			$device = $interface['device'];
			if ($only !== null && !in_array($device, $only, true)) {
				continue;
			}
			$label = strtoupper($interface['role']);
			if (preg_match('/\A[a-z][a-z0-9_]{0,14}\z/', $device) !== 1) {
				$failed[$device] = "$label: the device name is not a wireless clone.";
				continue;
			}
			try {
				$v = WirelessSettings::effective($doc, $interface['element']);
				$validated = WirelessSettings::validate($doc, $v, $v);
				$v = array_replace($v, $validated);
				$plan = $this->plan($doc, $v, $device);
				$digest = hash('sha256', json_encode($plan, JSON_THROW_ON_ERROR));
				if (!$force && ($plans[$device] ?? '') === $digest) {
					continue;
				}
				if (($this->command)(['/sbin/ifconfig', $device])->exitCode !== 0) {
					$failed[$device] = "$label: $device does not exist yet.";
					continue;
				}
				// A forced reapply can disturb an otherwise identical working plan.
				$plans[$device] = null;
				PrivateFile::replace($file, json_encode((object)$plans, JSON_THROW_ON_ERROR));
				$notes = [...$notes, ...$this->configure($doc, $v, $device, $plan)];
				$plans[$device] = $digest;
				$applied[] = $device;
			} catch (Throwable $error) {
				$failed[$device] = "$label: " . $error->getMessage();
			}
		}
		// A device that left the configuration loses its daemons.
		$wanted = array_column(self::interfaces($doc), 'device');
		foreach (array_keys($plans) as $device) {
			if (!in_array($device, $wanted, true) && ($only === null || in_array($device, $only, true))) {
				$this->stopDaemons((string)$device);
				$this->clear((string)$device);
				unset($plans[$device]);
			}
		}
		PrivateFile::replace($file, json_encode((object)$plans, JSON_THROW_ON_ERROR));
		return ['applied' => $applied, 'notes' => $notes, 'failed' => $failed];
	}

	/** Everything that decides what is done to one interface. Secrets only enter as the files they are written to. */
	private function plan(DOMDocument $doc, array $v, string $device): array {
		$radio = WirelessSettings::radioOf($device);
		$kind = WirelessDaemons::kind($v);
		$files = [];
		if ($kind === 'hostapd') {
			$files['hostapd'] = WirelessDaemons::hostapd($v, $device, $this->directory . "/hostapd_$device.dump");
		} elseif ($kind === 'wpa_supplicant') {
			$eap = str_contains($v['wpa_key_mgmt'], 'WPA-EAP') ? $this->eapMaterial($doc, $v, $device) : [];
			$files += $eap;
			$paths = ['ca' => isset($eap['eap.ca']) ? $this->directory . "/$device.ca" : null, 'cert' => isset($eap['eap.crt']) ? $this->directory . "/$device.crt" : null,
				'key' => isset($eap['eap.key']) ? $this->directory . "/$device.key" : null];
			$files['wpa_supplicant'] = WirelessDaemons::supplicant($v, $paths);
		}
		return ['settings' => WirelessCommands::settings($v, $radio), 'regulatory' => WirelessCommands::regulatory($v),
			'antennas' => WirelessCommands::antennas($v, $radio), 'distance' => WirelessCommands::distance($radio, (int)$v['distance']),
			'daemon' => $kind, 'files' => $files, 'mode' => $v['mode'], 'standard' => $v['standard']];
	}

	/** @return array<string,string> `eap.ca`, `eap.crt` and `eap.key` file contents of the EAP client */
	private function eapMaterial(DOMDocument $doc, array $v, string $device): array {
		$files = [];
		$chain = static function (DOMDocument $doc, string $refid): string {
			$authorities = new PkiSection($doc, 'ca');
			$text = '';
			for ($seen = []; $refid !== '' && !isset($seen[$refid]); $refid = (string)($ca['caref'] ?? '')) {
				$seen[$refid] = true;
				$ca = $authorities->find($refid);
				if ($ca === null) {
					break;
				}
				$text .= trim(PkiSection::pem($ca, 'crt')) . "\n";
			}
			return $text;
		};
		$ca = $chain($doc, (string)$v['wpa_eap_ca']);
		if (trim($ca) === '') {
			throw new RuntimeException('Choose the certificate authority that signed the server certificate.');
		}
		$files['eap.ca'] = $ca;
		if (str_contains((string)$v['wpa_eap_client_mode'], 'TLS')) {
			$cert = (new PkiSection($doc, 'cert'))->find((string)$v['wpa_eap_cert']);
			if ($cert === null || PkiSection::pem($cert, 'crt') === '' || PkiSection::pem($cert, 'prv') === '') {
				throw new RuntimeException('Choose a client certificate for TLS/TTLS.');
			}

			$files['eap.crt'] = trim(PkiSection::pem($cert, 'crt')) . "\n" . $chain($doc, (string)($cert['caref'] ?? ''));
			$files['eap.key'] = trim(PkiSection::pem($cert, 'prv')) . "\n";
		}
		return $files;
	}

	/** @return list<string> */
	private function configure(DOMDocument $doc, array $v, string $device, array $plan): array {
		$radio = WirelessSettings::radioOf($device);
		$notes = [];
		$run = function (array $argv) use (&$notes, $device): bool {
			$result = ($this->command)($argv);
			if ($result->exitCode !== 0) {
				$notes[] = "$device: " . basename($argv[0]) . ' ' . implode(' ', array_slice($argv, 1, 3)) . ' failed.';
			}
			return $result->exitCode === 0;
		};
		$this->stopDaemons($device);
		$this->clear($device);
		foreach ($plan['files'] as $name => $contents) {
			$target = match ($name) {
				'hostapd' => "hostapd_$device.conf", 'wpa_supplicant' => "wpa_supplicant_$device.conf",
				'eap.ca' => "$device.ca", 'eap.crt' => "$device.crt", 'eap.key' => "$device.key",
			};
			PrivateFile::replace($this->directory . '/' . $target, $contents);
		}
		foreach ([...$plan['antennas'], ...$plan['distance']] as $name => $value) {
			$run(['/sbin/sysctl', '-q', "$name=$value"]);
		}
		$this->regulate($doc, $v, $device, $radio, $run);
		$required = function (array $argv) use ($run, $device): void {
			if (!$run($argv)) {
				($this->command)(['/sbin/ifconfig', $device, 'down']);
				throw new RuntimeException("$device: " . basename($argv[0]) . ' failed.');
			}
		};
		if ($v['mode'] === 'hostap') {
			// The mode alone first: ifconfig refuses a mode and a channel in one call on an access point.
			$required(['/sbin/ifconfig', $device, 'mode', $plan['standard']]);
		}
		$required(['/sbin/ifconfig', $device, ...$plan['settings']]);
		$required(['/sbin/ifconfig', $device, 'up']);
		if ($plan['daemon'] !== null) {
			($this->sleep)(1);
			$required($this->daemonCommand($plan['daemon'], $device));
		}
		return $notes;
	}

	/**
	 * Regulatory settings take down every network on the radio, so they are only applied when they differ from what the clone reports.
	 * @param callable(list<string>): bool $run
	 */
	private function regulate(DOMDocument $doc, array $v, string $device, string $radio, callable $run): void {
		$report = ($this->command)(['/sbin/ifconfig', $device]);
		if (!WirelessCommands::regulatoryChanging($v, $report->stdout)) {
			return;
		}
		$running = [];
		foreach (DeviceCatalog::records($doc, new WirelessKind()) as $clone) {
			$name = (string)($clone['cloneif'] ?? '');
			if (($clone['if'] ?? '') === $radio && preg_match('/\A[a-z][a-z0-9_]{0,14}\z/', $name) === 1) {
				$state = ($this->command)(['/sbin/ifconfig', $name]);
				if ($state->exitCode === 0 && preg_match('/flags=[0-9a-f]+<[^>]*\bUP\b/', $state->stdout) === 1) {
					$running[] = $name;
					$run(['/sbin/ifconfig', $name, 'down']);
				}
			}
		}
		$run(['/sbin/ifconfig', $device, ...WirelessCommands::regulatory($v)]);
		foreach ($running as $name) {
			$run(['/sbin/ifconfig', $name, 'up']);
		}
	}

	/** @return list<string> */
	private function daemonCommand(string $daemon, string $device): array {
		$base = $this->directory . "/{$daemon}_$device";
		return $daemon === 'hostapd'
			? [$this->programs[$daemon], '-B', '-P', "$base.pid", "$base.conf"]
			: [$this->programs[$daemon], '-B', '-i', $device, '-P', "$base.pid", '-c', "$base.conf"];
	}

	private function stopDaemons(string $device): void {
		foreach (['hostapd', 'wpa_supplicant'] as $daemon) {
			$pid = $this->directory . "/{$daemon}_$device.pid";
			if (is_file($pid)) {
				// An unlocked daemon PID file can outlive its process. Match the launch for this device too.
				$pattern = preg_quote(implode(' ', $this->daemonCommand($daemon, $device)));
				$result = ($this->command)(['/bin/pkill', '-F', $pid, '-f', '-x', $pattern]);
				if (!in_array($result->exitCode, [0, 1], true)) throw new RuntimeException("Cannot stop $daemon for $device.");
			}
		}
	}

	/** Remove the files of one device; the next plan writes the ones it needs. */
	private function clear(string $device): void {
		foreach (["hostapd_$device.conf", "hostapd_$device.pid", "hostapd_$device.dump", "wpa_supplicant_$device.conf", "wpa_supplicant_$device.pid",
			"$device.ca", "$device.crt", "$device.key"] as $name) {
			$path = $this->directory . '/' . $name;
			if (is_file($path) || is_link($path)) {
				if (!@unlink($path)) {
					throw new RuntimeException('Could not remove an old wireless file.');
				}
			}
		}
	}
}
