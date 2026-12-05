<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\SystemIdentity;
use FreeSense\System\Hardware\CpuSecurity;
use FreeSense\System\Hardware\ThermalSensors;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Read fixed local FreeBSD observations. Individual unavailable metrics have no displayed value. */
final readonly class SystemStatus {
	public const string INFO = '/api/v1/system/info';
	public const string LIVE = '/api/v1/status/system';
	private const array IDENTITY = ['kern.ostype','kern.osrelease','kern.hostname','hw.model','hw.ncpu','hw.machine','machdep.bootmethod'];
	private const array METRICS = ['kern.ostype','dev.cpu.0.freq',
		'hw.pagesize','vm.stats.vm.v_page_count','vm.stats.vm.v_inactive_count','vm.stats.vm.v_laundry_count','vm.stats.vm.v_free_count'];

	public function __construct(private string $runtime = '/var/run/freesense-system-status', private string $etc = '/etc', private SystemFacts $facts = new SystemInfo()) {}

	private function kernel(array $names): array {
		$fields = [];
		foreach ($names as $name) {
			$value = $this->facts->sysctlOrNull($name);
			if ($value !== null) $fields[$name] = trim((string)$value);
		}
		// Optional OIDs may be absent on a supported architecture.
		if (($fields['kern.ostype'] ?? '') !== 'FreeBSD') throw new RuntimeException('FreeBSD system observations are unavailable.');
		return $fields;
	}

	private static function text(?string $raw, int $max = 160): ?string {
		$value = trim($raw ?? '');
		return $value !== '' && strlen($value) <= $max && !preg_match('/[^\x20-\x7e]/', $value) ? $value : null;
	}

	private static function count(?string $raw): ?int {
		return is_string($raw) && preg_match('/\A[0-9]{1,12}\z/', $raw) ? (int)$raw : null;
	}

	private function readFile(string $name, int $limit): ?string {
		$body = @file_get_contents($this->etc . '/' . $name, length:$limit + 1);
		return is_string($body) && strlen($body) <= $limit ? $body : null;
	}

	private function environment(string $key): ?string {
		return self::text($this->facts->kenvOrNull($key));
	}

	public function info(DOMDocument $document, int $now, ?int $changed = null): array {
		$values = $this->kernel(self::IDENTITY);
		try {
			$bootAt = $this->facts->uptime()['boot'];
		} catch (RuntimeException) {
			$bootAt = null;
		}
		$method = $values['machdep.bootmethod'] ?? null;
		if (!in_array($method,['UEFI','BIOS'],true)) {
			$method = preg_match('/\A[1-9][0-9]{0,4}\.[0-9]{1,5}\z/', $this->environment('efi-version') ?? '') ? 'UEFI' : null;
		}
		$timezone = (new DOMXPath($document))->evaluate('string(/freesense/system/timezone)');
		return ['name'=>SystemIdentity::name($document) ?? self::text($values['kern.hostname'] ?? null,253), 'product'=>'FreeSense',
			'version'=>self::text($this->readFile('version',128),128), 'arch'=>self::text($values['hw.machine'] ?? null,32),
			'cpu'=>self::text($values['hw.model'] ?? null), 'cpu_count'=>self::count($values['hw.ncpu'] ?? null),
			'kernel'=>self::text('FreeBSD ' . ($values['kern.osrelease'] ?? '')), 'boot_method'=>$method,
			'uptime_seconds'=>$bootAt !== null && $bootAt > 0 && $now >= $bootAt ? $now - $bootAt : null,
			'hardware'=>$this->environment('smbios.system.product'), 'bios'=>array_filter([
				'vendor'=>$this->environment('smbios.bios.vendor'), 'version'=>$this->environment('smbios.bios.version'),
				'date'=>$this->environment('smbios.bios.reldate')], static fn($value):bool=>$value !== null),
			'dns_servers'=>\FreeSense\Dns\SystemNameServers::observed($this->etc.'/resolv.conf'), 'config_changed'=>$changed,
			'timezone'=>in_array($timezone,\DateTimeZone::listIdentifiers(\DateTimeZone::ALL_WITH_BC),true) ? $timezone : null,
			'temperature'=>(new ThermalSensors($this->facts))->hottest(), 'cpu_security'=>(new CpuSecurity($this->facts))->read()];
	}

	private static function memory(array $values): ?array {
		$page = self::count($values['hw.pagesize'] ?? null);
		$pages = self::count($values['vm.stats.vm.v_page_count'] ?? null);
		if (!$page || $page > 1048576 || !$pages || $pages > intdiv(PHP_INT_MAX,$page)) return null;
		$available = 0;
		foreach (['inactive','laundry','free'] as $kind) {
			$count = self::count($values['vm.stats.vm.v_' . $kind . '_count'] ?? null);
			if ($count === null) return null;
			$available += $count;
		}
		return $available <= $pages ? ['used_bytes'=>($pages-$available)*$page,'total_bytes'=>$pages*$page] : null;
	}

	private function swap(): ?array {
		try {
			$memory = $this->facts->memory();
		} catch (RuntimeException) {
			return null;
		}
		['devices'=>$devices,'pages'=>$total,'used'=>$used] = $memory['swap'];
		$page = $memory['pagesize'];
		if ($devices < 1 || $total < 1 || $used < 0 || $used > $total || $page < 1 || $total > intdiv(PHP_INT_MAX,$page)) return null;
		return ['total_bytes'=>$total*$page,'used_bytes'=>$used*$page];
	}

	/** Pf state table size and limit for the System widget; null when the packet filter cannot be read. @return ?array{count:int,limit:?int} */
	private function states(): ?array {
		if (!$this->facts instanceof PfFacts) return null;
		try {
			$count = $this->facts->pfStatus()['states'] ?? null;
			$limit = null;
			foreach ($this->facts->pfLimits() as $row) if (($row['name'] ?? '') === 'states') $limit = $row['limit'];
		} catch (RuntimeException) {
			return null;
		}
		return is_int($count) && $count >= 0 ? ['count'=>$count,'limit'=>is_int($limit) ? $limit : null] : null;
	}

	/** Mbuf clusters in use and their limit. @return ?array{clusters:int,limit:?int} */
	private function mbufs(): ?array {
		$current = $this->facts->sysctlOrNull('vm.uma.mbuf_cluster.stats.current');
		$limit = $this->facts->sysctlOrNull('kern.ipc.nmbclusters');
		return is_int($current) && $current >= 0 ? ['clusters'=>$current,'limit'=>is_int($limit) ? $limit : null] : null;
	}

	/** Memory, swap and load averages without CPU ticks, for callers that keep their own CPU sample. @return array{memory:?array,swap:?array,load:?array} */
	public function resources(): array {
		$values = $this->kernel(self::METRICS);
		try {
			$average = $this->facts->loadAverage();
			$load = [$average['one'],$average['five'],$average['fifteen']];
		} catch (RuntimeException) {
			$load = null;
		}
		return ['memory'=>self::memory($values),'swap'=>$this->swap(),'load'=>$load];
	}

	/** The CPU usage since the previous sample (null readings for the first sample or when the ticks cannot be read). @return array{usage:?float,user:?float,system:?float,interrupt:?float,cores:list<?float>} */
	public function cpu(int $now): array {
		$boot = KernelBoot::identity($this->facts->sysctlOrNull('kern.boottime'));
		$ticks = $this->facts->sysctlOrNull('kern.cp_times');
		$usage = null;
		if ($boot !== null) {
			try { $usage = (new CpuUsage($this->runtime))->observe(is_array($ticks) ? implode(' ', $ticks) : '', $boot, $now); }
			catch (RuntimeException) { /* Report other readings if the private CPU sample cannot be kept. */ }
		}
		return $usage ?? ['usage'=>null,'user'=>null,'system'=>null,'interrupt'=>null,'cores'=>[]];
	}

	public function live(int $now): array {
		$values = $this->kernel(self::METRICS);
		$usage = $this->cpu($now);
		try {
			$average = $this->facts->loadAverage();
			$load = [$average['one'],$average['five'],$average['fifteen']];
		} catch (RuntimeException) {
			$load = null;
		}
		return ['cpu'=>$usage + [
			'load'=>$load,'freq_mhz'=>self::count($values['dev.cpu.0.freq'] ?? null)], 'memory'=>self::memory($values),
			'swap'=>$this->swap(), 'thermal'=>(new ThermalSensors($this->facts))->read(), 'states'=>$this->states(), 'mbufs'=>$this->mbufs(), 'time'=>gmdate('c',$now)];
	}
}
