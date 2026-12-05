<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/**
 * The bogon network tables of "Block bogon networks" (1.2 `<bogons>` / `<bogonsv6>`, filled from /etc/bogons and the periodic
 * rc.update_bogons.sh). The policy only references the tables (HostDefaults renders the per-interface blocks); their members
 * follow the downloaded lists, not the confirmed generation, so the engine treats them as externally owned
 * (FsFilterRuntime::EXTERNAL_TABLES) and this owner loads them after every activation and after every update.
 *
 * The System package ships an initial list (share/FreeSense/bogons); `freesense-bogons update` downloads the full lists
 * (Team Cymru, as 1.2) into /var/db/freesense-bogons, validates every line and replaces the live tables. The update frequency
 * is the 1.2 setting System > Advanced > Firewall & NAT > Update Frequency (`system/bogons/interval`, monthly by default).
 */
final readonly class BogonTables {
	public const string TABLE4 = 'bogons';
	public const string TABLE6 = 'bogonsv6';
	public const string SHIPPED = '/usr/local/share/FreeSense/bogons';
	public const string STATE = '/var/db/freesense-bogons';
	public const array URLS = [self::TABLE4 => 'https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt',
		self::TABLE6 => 'https://www.team-cymru.org/Services/Bogons/fullbogons-ipv6.txt'];
	public const array INTERVALS = ['monthly' => 2592000, 'weekly' => 604800, 'daily' => 86400];
	/** 1.2 raised the PF table entry limit to this when the IPv6 bogon table is in use. */
	public const int TABLE_ENTRIES = 400000;
	private const int MAX_ENTRIES = 300000;

	/** @param ?Closure(list<string>, int): CommandOutput $command */
	public function __construct(private string $shipped = self::SHIPPED, private string $state = self::STATE, private ?Closure $command = null) {}

	/** The interfaces that block bogons and whether the IPv6 table is used too (IPv6 allowed), from the saved configuration. */
	public static function devices(DOMDocument $doc): array {
		$devices = [];
		foreach ((new DOMXPath($doc))->query('/*/interfaces/*[blockbogons][enable][not(disabled)]') as $element) {
			$device = XmlFields::optionalText($element, 'if');
			if ($device !== null && preg_match('/\A[a-z][a-z0-9_.]{0,14}\z/', $device) === 1 && !in_array($device, $devices, true)) {
				$devices[] = $device;
			}
		}
		return $devices;
	}

	public static function interval(DOMDocument $doc): string {
		$value = trim((string)(new DOMXPath($doc))->evaluate('string(/*/system/bogons/interval)'));
		return isset(self::INTERVALS[$value]) ? $value : 'monthly';
	}

	/** The list file a table is loaded from: the last downloaded list, else the shipped one. */
	public function file(string $table): string {
		self::requireTable($table);
		$downloaded = $this->state . '/' . $table;
		return is_file($downloaded) && filesize($downloaded) > 0 ? $downloaded : $this->shipped . '/' . $table;
	}

	/** Replace the live table members from the list file. @return int the number of entries loaded */
	public function load(string $table): int {
		$file = $this->file($table);
		$count = count(self::read((string)@file_get_contents($file), $table));
		$result = $this->run(['/sbin/pfctl', '-q', '-t', $table, '-T', 'replace', '-f', $file]);
		if ($result->exitCode !== 0) {
			throw new RuntimeException("The $table table could not be loaded.");
		}
		return $count;
	}

	/** Load every table the given policy references (after an activation). @return array<string,int> */
	public function loadFor(?HostDefaults $host): array {
		$loaded = [];
		foreach ($host?->bogonTables() ?? [] as $table) {
			$loaded[$table] = $this->load($table);
		}
		return $loaded;
	}

	/**
	 * Store downloaded list text after validating every line (CIDR of the table's family, comments and blanks skipped; fc00::/7
	 * is left to "Block private networks", as 1.2 did). @return int the number of entries
	 */
	public function store(string $table, string $text): int {
		$entries = self::read($text, $table);
		if ($entries === []) {
			throw new InvalidArgumentException("The downloaded $table list is empty.");
		}
		if (!is_dir($this->state) && !@mkdir($this->state, 0755, true) && !is_dir($this->state)) {
			throw new RuntimeException('The bogon list directory cannot be created.');
		}
		$temporary = $this->state . '/.' . $table . '.' . bin2hex(random_bytes(4));
		if (@file_put_contents($temporary, implode("\n", $entries) . "\n") === false || !@rename($temporary, $this->state . '/' . $table)) {
			@unlink($temporary);
			throw new RuntimeException("The $table list cannot be written.");
		}
		@file_put_contents($this->state . '/updated', (string)time());
		return count($entries);
	}

	/**
	 * Download one full list (Team Cymru, as 1.2 rc.update_bogons.sh), validate and store it. Loading it into the live table is
	 * the caller's step. @return int the number of entries stored
	 */
	public function download(string $table): int {
		self::requireTable($table);
		$file = tempnam(sys_get_temp_dir(), 'fs-bogons-');
		if ($file === false) {
			throw new RuntimeException('The bogon list cannot be downloaded here.');
		}
		try {
			$fetch = $this->run(['/usr/bin/fetch', '-q', '-T', '60', '-o', $file, self::URLS[$table]]);
			if ($fetch->exitCode !== 0) {
				throw new RuntimeException("The $table list could not be downloaded.");
			}
			return $this->store($table, (string)file_get_contents($file, length: 4194304));
		} finally {
			@unlink($file);
		}
	}

	/** Whether an update is due for the interval (no successful update yet, or older than the interval). */
	public function due(string $interval, int $now): bool {
		$stamp = (int)trim((string)@file_get_contents($this->state . '/updated'));
		return $stamp <= 0 || $now - $stamp >= (self::INTERVALS[$interval] ?? self::INTERVALS['monthly']);
	}

	/** @return list<string> the validated entries of a list text */
	public static function read(string $text, string $table): array {
		self::requireTable($table);
		$entries = [];
		foreach (preg_split('/\R/', $text) ?: [] as $line) {
			$line = trim(preg_replace('/#.*/', '', $line) ?? '');
			if ($line === '') continue;
			$ip = IpLiteral::parse($line);
			if ($ip === null || ($ip->version() === 6) !== ($table === self::TABLE6)) {
				throw new InvalidArgumentException("The $table list has an invalid entry.");
			}
			if ($table === self::TABLE6 && strtolower($line) === 'fc00::/7') continue;
			$entries[] = $ip->selector();
			if (count($entries) > self::MAX_ENTRIES) {
				throw new InvalidArgumentException("The $table list is too long.");
			}
		}
		return $entries;
	}

	private static function requireTable(string $table): void {
		if (!in_array($table, [self::TABLE4, self::TABLE6], true)) {
			throw new InvalidArgumentException('Unknown bogon table.');
		}
	}

	private function run(array $argv): CommandOutput {
		return ($this->command ?? CommandOutput::read(...))($argv, 65536);
	}
}
