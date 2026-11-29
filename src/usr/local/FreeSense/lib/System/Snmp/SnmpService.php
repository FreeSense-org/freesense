<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Snmp;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\PidfileDaemon;
use FreeSense\System\StepFailure;
use InvalidArgumentException;

/**
 * Runs base bsnmpd from the stored settings (pinned services_snmpd_configure()): writes /var/etc/snmpd.conf with mode 0600
 * (it holds the communities) and starts, restarts or stops the daemon. It listens on exactly the selected addresses; a
 * selection that resolves to no address keeps it stopped instead of listening everywhere. No firewall rule is added.
 */
final readonly class SnmpService {
	public const string BINARY = '/usr/sbin/bsnmpd';
	public const string CONFIG = '/var/etc/snmpd.conf';
	public const string PIDFILE = '/var/run/snmpd.pid';
	/** Module file paths; the ucd and regex modules come from their packages. */
	private const array MODULES = ['mibii' => ['mibII', '/usr/lib/snmp_mibII.so'], 'netgraph' => ['netgraph', '/usr/lib/snmp_netgraph.so'],
		'pf' => ['pf', '/usr/lib/snmp_pf.so'], 'hostres' => ['hostres', '/usr/lib/snmp_hostres.so'],
		'bridge' => ['bridge', '/usr/lib/snmp_bridge.so'], 'ucd' => ['ucd', '/usr/local/lib/snmp_ucd.so'],
		'regex' => ['regex', '/usr/local/lib/snmp_regex.so']];

	private PidfileDaemon $daemon;

	/**
	 * @param Closure(list<string>, ?int=): CommandOutput $command
	 * @param ?Closure(): array<string,array<string,mixed>> $devices live devices with their addresses
	 */
	public function __construct(Closure $command = CommandOutput::read(...), private string $root = '',
		private AtomicTextFile $files = new AtomicTextFile(), private ?Closure $devices = null) {
		$this->daemon = new PidfileDaemon(self::BINARY, self::PIDFILE, $command, $root);
	}

	public function installed(): bool {
		return $this->daemon->installed();
	}

	public function running(): bool {
		return $this->daemon->running();
	}

	/** The addresses to listen on, or [] when the selection has none now. `0.0.0.0` and `::` mean All. */
	public function addresses(DOMDocument $document): array {
		$settings = SnmpSettings::fromDocument($document);
		$v4 = str_contains($settings->texts['ipprotocol'], '4');
		$v6 = str_contains($settings->texts['ipprotocol'], '6');
		if (in_array('all', $settings->bind, true)) {
			return [...($v4 ? ['0.0.0.0'] : []), ...($v6 ? ['::'] : [])];
		}
		$devices = $this->devices !== null ? ($this->devices)() : (new SnapshotCollector())->collect()->devices;
		$result = [];
		foreach ($settings->bind as $entry) {
			if ($entry === 'lo0') {
				array_push($result, ...($v4 ? ['127.0.0.1'] : []), ...($v6 ? ['::1'] : []));
				continue;
			}
			try {
				if (str_starts_with($entry, '_vip')) {
					$address = (string)(VirtualIps::choices($document)[substr($entry, 4)]['address'] ?? '');
					if ($address !== '' && (str_contains($address, ':') ? $v6 : $v4)) $result[] = $address;
					continue;
				}
				$binding = InterfaceBinding::selectableBindings($document)[$entry] ?? null;
			} catch (InvalidArgumentException) {
				continue;
			}
			if ($binding === null) continue;
			foreach (['inet' => $v4, 'inet6' => $v6] as $family => $wanted) {
				foreach ($wanted ? ($devices[$binding->device][$family] ?? []) : [] as $row) {
					$address = (string)($row['address'] ?? '');
					if ($address !== '' && !str_starts_with(strtolower($address), 'fe80:')) {
						$result[] = $address;
						break;
					}
				}
			}
		}
		return array_values(array_unique(array_filter($result, static fn(string $a): bool => filter_var($a, FILTER_VALIDATE_IP) !== false)));
	}

	/** The configuration text, or null when the daemon is disabled. A setting that cannot be written exactly is refused. */
	public function configuration(DOMDocument $document): ?string {
		$settings = SnmpSettings::fromDocument($document);
		if (!$settings->enabled) return null;
		$t = $settings->texts;
		foreach (['syslocation', 'syscontact', 'rocommunity', 'trapstring', 'trapserver'] as $field) {
			if (!SnmpSettings::safeText($t[$field])) throw new StepFailure('A stored SNMP value contains characters that cannot be written. Save the settings again.');
		}
		if ($t['rocommunity'] === '' || !SnmpSettings::validPort($t['pollport'])) {
			throw new StepFailure('SNMP needs a read community string and a polling port.');
		}
		$addresses = $this->addresses($document);
		if ($addresses === []) throw new StepFailure('None of the selected interfaces has an address, so SNMP does not run.');
		$traps = $settings->traps && $t['trapstring'] !== '' && SnmpSettings::validPort($t['trapserverport'])
			&& preg_match('/\A[A-Za-z0-9_.:-]+\z/', $t['trapserver']) === 1;
		$path = new DOMXPath($document);
		$description = trim('FreeSense ' . $path->evaluate('string(/*/system/hostname)') . '.' . $path->evaluate('string(/*/system/domain)') . ' '
			. $this->version() . ' ' . php_uname('s') . ' ' . php_uname('r') . ' ' . php_uname('m'));
		$description = (string)preg_replace('/[^A-Za-z0-9 ._()+-]/', '', $description);

		$text = "# Managed by FreeSense (Services > SNMP).\nlocation := \"{$t['syslocation']}\"\ncontact := \"{$t['syscontact']}\"\n"
			. "read := \"{$t['rocommunity']}\"\n";
		if ($traps) $text .= "traphost := {$t['trapserver']}\ntrapport := {$t['trapserverport']}\ntrap := \"{$t['trapstring']}\"\n";
		$text .= "system := 1\n\n%snmpd\nsysDescr = \"$description\"\nbegemotSnmpdDebugDumpPdus = 2\nbegemotSnmpdDebugSyslogPri = 7\n"
			. "begemotSnmpdCommunityString.0.1 = $(read)\n";
		if ($traps) {
			$text .= "begemotTrapSinkStatus.[$(traphost)].$(trapport) = 4\nbegemotTrapSinkVersion.[$(traphost)].$(trapport) = 2\n"
				. "begemotTrapSinkComm.[$(traphost)].$(trapport) = $(trap)\n";
		}
		$text .= "begemotSnmpdCommunityDisable = 1\n";
		foreach ($addresses as $address) {
			$packed = (string)inet_pton($address);
			$family = strlen($packed) === 4 ? '1.4' : '2.16';
			$text .= "begemotSnmpdTransInetStatus.$family." . implode('.', array_map('ord', str_split($packed))) . ".{$t['pollport']}.1 = 4\n";
		}
		$text .= "begemotSnmpdLocalPortStatus.\"/var/run/snmpd.sock\" = 1\nbegemotSnmpdLocalPortType.\"/var/run/snmpd.sock\" = 4\n"
			. "sysContact = $(contact)\nsysLocation = $(location)\nsysObjectId = 1.3.6.1.4.1.12325.1.1.2.1.$(system)\nsnmpEnableAuthenTraps = 2\n";
		$netgraph = false;
		foreach (self::MODULES as $module => [$name, $file]) {
			// A module whose package is missing would stop the daemon from starting.
			if (!$settings->modules[$module] || ($this->root === '' && str_starts_with($file, '/usr/local/') && !is_file($file))) continue;
			$text .= "begemotSnmpdModulePath.\"$name\" = \"$file\"\n";
			$netgraph = $netgraph || $module === 'netgraph';
		}
		if ($netgraph) $text .= "%netgraph\nbegemotNgControlNodeName = \"snmpd\"\n";
		return $text . "\n";
	}

	/** Bring the daemon in line with the saved settings. The message is safe to show. */
	public function apply(DOMDocument $document): string {
		if (SnmpSettings::fromDocument($document)->enabled && !$this->daemon->installed()) {
			throw new StepFailure('The SNMP daemon (bsnmpd) is not installed on this system.');
		}
		$this->stop();
		$text = $this->configuration($document);
		if ($text === null) return 'The SNMP daemon is disabled.';
		// bsnmpd logs errors without a printcap file (pinned behaviour).
		if (!file_exists($this->root . '/etc/printcap')) $this->files->write($this->root . '/etc/printcap', "# Empty file for bsnmpd.\n");
		$this->files->write($this->root . self::CONFIG, $text, 0600);
		$this->daemon->start(['-c', self::CONFIG, '-p', self::PIDFILE]);
		return 'SNMP settings applied and the daemon started.';
	}

	public function stop(): void {
		$this->daemon->stop();
		if (is_file($this->root . self::CONFIG)) unlink($this->root . self::CONFIG);
	}

	private function version(): string {
		$text = @file_get_contents($this->root . '/etc/version', length: 129);
		return is_string($text) ? trim($text) : '';
	}
}
