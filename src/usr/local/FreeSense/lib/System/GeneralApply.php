<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Dns\Forwarder\ForwarderConfig;
use FreeSense\Dns\SystemNameServers;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\System\Ntp\NtpService;
use Throwable;

/**
 * Bring the running appliance in line with the saved General Setup, one explicit step at a time, and read each result back.
 * Steps are independent and repeatable, so the same class serves the save flow, boot and recovery. Commands go through the
 * injected runner as fixed executables with argument vectors; file paths are relative to an injectable root. A step that fails
 * does not stop the others, and no diagnostic text from the system reaches the caller.
 *
 * Out of scope here (owned elsewhere): the DNS Resolver restart (its own Apply reads the saved servers), the NTP daemon
 * lifecycle (the NTP service), firewall reconfiguration and the log collector's timezone (they do not depend on these values).
 */
final readonly class GeneralApply {
	public const string ROUTE_RECEIPT = '/var/db/freesense/general-dns-routes.json';

	public function __construct(private Closure $command = CommandOutput::read(...), private string $root = '',
		private AtomicTextFile $files = new AtomicTextFile(), private NameResolution $names = new NameResolution()) {}

	/** @return list<ApplyStep> */
	public function apply(DOMDocument $document, GeneralSettings $settings, DnsGatewayCatalog $gateways): array {
		return [
			$this->step('hostname', fn(): string => $this->hostname($settings)),
			$this->step('hosts', fn(): string => $this->hosts($document, $settings)),
			$this->step('resolver', fn(): string => $this->resolver($document, $settings)),
			$this->step('routes', fn(): string => $this->routes($settings, $gateways)),
			$this->step('timezone', fn(): string => $this->timezone($settings->timezone)),
			$this->step('ntp', fn(): string => $this->ntp($document, $settings)),
		];
	}

	/** Rewrite resolv.conf alone: a local name server (DNS Forwarder) started or stopped. */
	public function resolverFile(DOMDocument $document, GeneralSettings $settings): ApplyStep {
		return $this->step('resolver', fn(): string => $this->resolver($document, $settings));
	}

	private function step(string $name, Closure $run): ApplyStep {
		try {
			return new ApplyStep($name, true, $run());
		} catch (StepFailure $failure) {
			return new ApplyStep($name, false, $failure->getMessage());
		} catch (Throwable) {
			return new ApplyStep($name, false, 'The step could not be completed.');
		}
	}

	private function run(array $argv, int $limit = 4096): CommandOutput {
		return ($this->command)($argv, $limit);
	}

	private function path(string $path): string {
		return $this->root . $path;
	}

	private function write(string $path, string $contents, string $what, int $mode = 0644): void {
		$this->files->write($this->path($path), $contents, $mode);
		if ($this->files->read($this->path($path)) !== $contents) throw new StepFailure("$what was written but reads back differently.");
	}

	private function hostname(GeneralSettings $settings): string {
		$fqdn = $settings->fqdn();
		if ($this->run(['/bin/hostname', $fqdn])->exitCode !== 0) throw new StepFailure('The host name could not be set.');
		// The host ID (used by ZFS) is derived once and kept; starting the service is repeatable.
		if ($this->run(['/usr/sbin/service', 'hostid', 'start'])->exitCode !== 0) throw new StepFailure('The host ID service could not be started.');
		$read = $this->run(['/bin/hostname']);
		if ($read->exitCode !== 0 || trim($read->stdout) !== $fqdn) throw new StepFailure('The running host name differs from the saved one.');
		return "Host name is $fqdn.";
	}

	private function hosts(DOMDocument $document, GeneralSettings $settings): string {
		$addresses = [];
		try {
			[$primary] = ApplianceTopology::of($document)->management($document)->configuredStaticIpv4();
			$addresses[] = $primary;
		} catch (Throwable) {
			// No static LAN (or only interface) address yet: only the localhost entries are written.
		}
		$this->write('/etc/hosts', $this->names->hosts($settings, $addresses), 'The hosts file');
		return 'Hosts file written.';
	}

	/** @return list<string> */
	private function learned(string $pattern, Closure $accept): array {
		$values = [];
		$files = glob($this->path($pattern)) ?: [];
		sort($files);
		foreach ($files as $file) {
			foreach (preg_split('/\R/', $this->files->read($file, 8192) ?? '', -1, PREG_SPLIT_NO_EMPTY) ?: [] as $line) {
				$value = trim($line);
				if ($accept($value)) $values[] = $value;
			}
		}
		return $values;
	}

	private function resolver(DOMDocument $document, GeneralSettings $settings): string {
		$path = new DOMXPath($document);
		// A resolver on another port does not serve the firewall's own lookups: resolv.conf has no port.
		$local = ((bool)$path->evaluate('boolean(/freesense/unbound/enable)')
				&& in_array(trim($path->evaluate('string(/freesense/unbound/port)')), ['', '53'], true)) || ForwarderConfig::servesLocalhost($document);
		$edns = $local && (bool)$path->evaluate('boolean(/freesense/unbound/edns)');
		$dynamic = $settings->dnsAllowOverride
			? $this->learned('/var/etc/nameserver_*', static fn(string $value): bool => !str_contains($value, '%') && SystemNameServers::address($value) !== null) : [];
		$search = $settings->dnsAllowOverride
			? $this->learned('/var/etc/searchdomain_*', static fn(string $value): bool => \FreeSense\Validation\TextFormat::Hostname->accepts($value)) : [];
		$this->write('/etc/resolv.conf', $this->names->resolvConf($settings, $local, $dynamic, $search, $edns), 'The resolver configuration');
		// Stop resolvconf(8) from rewriting the file.
		$this->write('/etc/resolvconf.conf', NameResolution::RESOLVCONF, 'The resolvconf configuration');
		return 'Resolver configuration written.';
	}

	/** Host routes that pin DNS servers to gateways. A receipt of the routes this step added keeps removal exact. */
	private function routes(GeneralSettings $settings, DnsGatewayCatalog $gateways): string {
		$receiptPath = $this->path(self::ROUTE_RECEIPT);
		$stored = json_decode($this->files->read($receiptPath) ?? '[]', true);
		$owned = [];
		foreach (is_array($stored) ? $stored : [] as $route) {
			if (is_array($route) && is_string($route['address'] ?? null) && is_string($route['gateway'] ?? null)
				&& SystemNameServers::address($route['address']) !== null) $owned[] = ['address' => $route['address'], 'gateway' => $route['gateway']];
		}
		$wanted = [];
		foreach ($settings->dnsServers as $entry) {
			$hop = $entry->hasGateway() ? $gateways->nextHop($entry->gateway) : null;
			if ($hop !== null && $gateways->connectedNetwork($entry->address) === null) $wanted[] = ['address' => $entry->address, 'gateway' => $hop];
		}
		foreach ($owned as $route) {
			// Remove every route this step owns, even one that is still wanted, so a changed gateway never keeps its old path.
			$this->run(self::routeArguments('delete', $route));
		}
		foreach ($wanted as $route) {
			if ($this->run(self::routeArguments('add', $route))->exitCode !== 0 && $this->run(self::routeArguments('change', $route))->exitCode !== 0) {
				$this->files->write($receiptPath, json_encode($wanted, JSON_THROW_ON_ERROR), 0600);
				throw new StepFailure('A DNS server route could not be installed.');
			}
		}
		$this->files->write($receiptPath, json_encode($wanted, JSON_THROW_ON_ERROR), 0600);
		return $wanted === [] ? 'No DNS server routes needed.' : count($wanted) . ' DNS server route(s) installed.';
	}

	/** @param array{address:string,gateway:string} $route */
	public static function routeArguments(string $verb, array $route): array {
		return ['/sbin/route', '-q', $verb, '-host', ...(str_contains($route['address'], ':') ? ['-inet6'] : []), $route['address'], $route['gateway']];
	}

	/** Apply only the two General time settings and verify zone data and the requested service state. */
	public function applyTime(DOMDocument $document): bool {
		$system = (new DOMXPath($document))->query('/freesense/system')->item(0);
		$zone = trim((string)(new DOMXPath($document))->evaluate('string(timezone)',$system)) ?: GeneralSettings::DEFAULT_TIMEZONE;
		$catalog = new TimezoneCatalog($this->root.TimezoneCatalog::ROOT);
		if (!$catalog->contains($zone)) throw new StepFailure('The selected time zone is unavailable.');
		$this->timezone($zone);
		$source = hash_file('sha256',$this->root.TimezoneCatalog::ROOT.'/'.$zone);
		$applied = is_file($this->root.'/etc/localtime') ? hash_file('sha256',$this->root.'/etc/localtime') : false;
		if ($source===false || $applied!==$source) throw new StepFailure('The installed time zone did not match the selected zone.');
		$service = new NtpService($this->command,$this->root,$this->files);
		$service->apply($document);
		return $service->running() === \FreeSense\System\Ntp\NtpSettings::fromDocument($document)->enabled;
	}

	private function timezone(string $zone): string {
		// tzsetup(8) fails without the newline.
		$this->write('/var/db/zoneinfo', $zone . "\n", 'The timezone file');
		if ($this->run(['/usr/sbin/tzsetup', '-r'])->exitCode !== 0) throw new StepFailure('The timezone could not be applied.');
		return "Timezone is {$zone}.";
	}

	/** The NTP service owns ntpd.conf: it renders the saved time servers together with the Services > NTP settings. */
	private function ntp(DOMDocument $document, GeneralSettings $settings): string {
		return (new NtpService($this->command, $this->root, $this->files))->apply($document, $settings->timeServers);
	}
}
