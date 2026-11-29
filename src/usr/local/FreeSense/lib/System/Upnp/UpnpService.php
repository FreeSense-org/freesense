<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Upnp;

use FreeSense\Firewall\Shaper\ShaperPolicy;
use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Firewall\Automatic\ServicePermits;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\PidfileDaemon;
use FreeSense\System\StepFailure;

/**
 * Runs miniupnpd from the stored settings: writes /var/etc/miniupnpd.conf (the pinned sync_package_miniupnpd() lines, plus
 * the pf tag the firewall passes forwarded mappings by), starts, restarts or stops the daemon, empties its pf anchor when it
 * stops and reads the live mappings from that anchor. It listens on internal interfaces only.
 */
final readonly class UpnpService {
	public const string BINARY = '/usr/local/sbin/miniupnpd';
	public const string CONFIG = '/var/etc/miniupnpd.conf';
	public const string PIDFILE = '/var/run/miniupnpd.pid';
	public const int HTTP_PORT = 2189;
	public const int MAX_MAPPINGS = 4096;

	private PidfileDaemon $daemon;

	/**
	 * @param Closure(list<string>, ?int=): CommandOutput $command
	 * @param ?Closure(string): ?string $mac the MAC address of a device
	 */
	public function __construct(private Closure $command = CommandOutput::read(...), private string $root = '',
		private AtomicTextFile $files = new AtomicTextFile(), private ?Closure $mac = null) {
		$this->daemon = new PidfileDaemon(self::BINARY, self::PIDFILE, $command, $root);
	}

	public function installed(): bool {
		return $this->daemon->installed();
	}

	public function running(): bool {
		return $this->daemon->running();
	}

	/** The configuration text, or null when the service is off or has no usable internal interface. */
	public function configuration(DOMDocument $document): ?string {
		$settings = UpnpSettings::fromDocument($document);
		$external = $settings->externalDevice($document);
		if (!$settings->enabled || $external === null) return null;
		$listen = [];
		$address = '';
		foreach ($settings->internalBindings($document) as $binding) {
			$ip = trim($binding->field('ipaddr') ?? '');
			if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) continue;
			$listen[] = $binding->device;
			$address = $address === '' ? $ip : $address;
		}
		if ($listen === []) return null;
		$text = $settings->texts;
		$flags = $settings->flags;
		// One value, one line: a stored value with a line break is left out rather than written.
		$clean = static fn(string $value): string => preg_match('/[\x00-\x1f\x7f]/', $value) === 1 ? '' : $value;
		$lines = ['ext_ifname=' . $external, 'port=' . self::HTTP_PORT];
		foreach ($listen as $device) $lines[] = 'listening_ip=' . $device;
		$override = $clean($text['overridewanip']);
		if ($override !== '' && filter_var($override, FILTER_VALIDATE_IP) !== false) $lines[] = 'ext_ip=' . $override;
		if ((int)$text['download'] > 0 && (int)$text['upload'] > 0) {
			$lines[] = 'bitrate_down=' . (int)$text['download'] * 1000;
			$lines[] = 'bitrate_up=' . (int)$text['upload'] * 1000;
		}
		// Port mappings join this ALTQ queue, when the shaper loads it (1.2 "Traffic Shaping").
		if ($text['upnpqueue'] !== '' && self::shaped($document, $text['upnpqueue'])) $lines[] = 'queue=' . $text['upnpqueue'];
		if ($flags['logpackets']) $lines[] = 'packet_log=yes';
		if ($flags['sysuptime']) $lines[] = 'system_uptime=yes';
		$lines[] = 'secure_mode=yes';
		$lines[] = 'anchor=' . ServicePermits::UPNP_ANCHOR;
		$lines[] = 'tag=' . ServicePermits::UPNP_TAG;
		$lines[] = 'presentation_url=' . ($clean($text['presentationurl']) ?: self::webUiUrl($document, $address));
		$uuid = $this->uuid($document, $external);
		$lines[] = 'uuid=' . $uuid;
		$lines[] = 'serial=' . strtoupper(substr($uuid, 0, 8));
		$model = $clean($text['modelnumber']) ?: $this->version();
		if ($model !== '') $lines[] = 'model_number=' . $model;
		foreach ($settings->acl as $entry) {
			$entry = UpnpSettings::aclEntry($entry);
			// An entry that cannot be written exactly must not silently widen what the list denies.
			if ($entry === null) throw new StepFailure('A stored UPnP access list entry is not valid. Save the settings again.');
			$lines[] = $entry;
		}
		if ($flags['permdefault']) $lines[] = 'deny 1-65535 0.0.0.0/0 1-65535';
		$lines[] = 'enable_upnp=' . ($flags['enable_upnp'] ? 'yes' : 'no');
		$lines[] = 'enable_pcp_pmp=' . ($flags['enable_natpmp'] ? 'yes' : 'no');
		if ($flags['enable_stun'] && $clean($text['stun_host']) !== '' && !str_contains($text['stun_host'], ' ')) {
			$lines[] = 'ext_perform_stun=yes';
			$lines[] = 'ext_stun_host=' . $text['stun_host'];
			if ((int)$text['stun_port'] > 0 && (int)$text['stun_port'] <= 65535) $lines[] = 'ext_stun_port=' . (int)$text['stun_port'];
		}
		return "# Managed by FreeSense (Services > UPnP IGD & PCP).\n" . implode("\n", $lines) . "\n";
	}

	private static function shaped(DOMDocument $document, string $queue): bool {
		try {
			return in_array($queue, ShaperPolicy::fromDocument($document)?->names ?? [], true);
		} catch (\InvalidArgumentException) {
			return false;
		}
	}

	/** Bring the daemon in line with the saved settings. The message is safe to show. */
	public function apply(DOMDocument $document): string {
		try {
			$text = $this->configuration($document);
		} catch (StepFailure $failure) {
			$this->stop();
			throw $failure;
		}
		if ($text === null) {
			$this->stop();
			return UpnpSettings::fromDocument($document)->enabled
				? 'UPnP is enabled but no internal interface with an IPv4 address is selected, so it does not run.' : 'UPnP IGD & PCP is disabled.';
		}
		if (!$this->daemon->installed()) throw new StepFailure('The UPnP daemon (miniupnpd) is not installed on this system.');
		$this->daemon->stop();
		$this->files->write($this->root . self::CONFIG, $text, 0600);
		$this->daemon->start(['-f', self::CONFIG, '-P', self::PIDFILE]);
		return 'UPnP IGD & PCP settings applied and the service started.';
	}

	/** Stop the daemon, remove its configuration and drop every mapping it had loaded. */
	public function stop(): void {
		$configured = is_file($this->root . self::CONFIG);
		$this->daemon->stop();
		if ($configured) {
			$this->flush();
			@unlink($this->root . self::CONFIG);
		}
	}

	/** Delete all port maps (1.2 status_upnp.php): empty the anchor and restart, clients ask again when they need one. */
	public function deleteMappings(DOMDocument $document): string {
		$this->stop();
		$this->flush();
		$this->apply($document);
		return 'Port maps have been deleted and the service restarted.';
	}

	private function flush(): void {
		($this->command)(['/sbin/pfctl', '-a', ServicePermits::UPNP_ANCHOR, '-F', 'all'], 65536);
	}

	/** @return list<array{interface:string,protocol:string,external_port:string,internal_address:string,internal_port:string,source_address:string,source_port:string,description:string}> */
	public function mappings(): array {
		$result = ($this->command)(['/sbin/pfctl', '-a', ServicePermits::UPNP_ANCHOR, '-s', 'nat', '-P'], 4194304);
		if ($result->exitCode !== 0) throw new StepFailure('The port maps could not be read from the firewall.');
		return self::parseMappings($result->stdout);
	}

	/** The redirect rules pfctl prints for the anchor, one mapping per line. */
	public static function parseMappings(string $output): array {
		$maps = [];
		foreach (explode("\n", $output) as $line) {
			if (!str_starts_with($line, 'rdr ') || preg_match('/ on (?<iface>[a-z0-9_.]+) inet6? proto (?<proto>[a-z0-9]+) from (?<src>\S+)(?: port (?:= )?(?<sport>[^ ]+))?'
				. ' to (?<ext>\S+) port = (?<eport>[0-9a-z-]+)(?<options>.*?) -> (?<address>[0-9a-fA-F.:]+) port (?<port>[0-9a-z-]+)/', $line, $match) !== 1) continue;
			$description = preg_match('/ label "((?:[^"\\\\]|\\\\.)*)"/', $match['options'], $label) === 1 ? stripcslashes($label[1]) : '';
			$maps[] = ['interface' => $match['iface'], 'protocol' => strtoupper($match['proto']), 'external_port' => $match['eport'],
				'internal_address' => $match['address'], 'internal_port' => $match['port'], 'source_address' => $match['src'],
				'source_port' => $match['sport'] ?? '', 'description' => $description];
			if (count($maps) >= self::MAX_MAPPINGS) break;
		}
		return $maps;
	}

	private static function webUiUrl(DOMDocument $document, string $address): string {
		$path = new DOMXPath($document);
		$protocol = $path->evaluate('string(/*/system/webgui/protocol)') === 'http' ? 'http' : 'https';
		$port = trim((string)$path->evaluate('string(/*/system/webgui/port)'));
		return "$protocol://$address" . (preg_match('/\A[0-9]{1,5}\z/', $port) === 1 ? ":$port" : '') . '/';
	}

	/** A stable identity for clients, derived from the external interface's hardware address (the host name without one). */
	private function uuid(DOMDocument $document, string $device): string {
		$mac = ($this->mac ?? static fn(string $d): ?string => (new SnapshotCollector())->collect($d)->devices[$d]['mac'] ?? null)($device);
		$hash = md5($mac ?? 'freesense ' . (new DOMXPath($document))->evaluate('string(/*/system/hostname)') . ' ' . $device);
		return substr($hash, 0, 8) . '-' . substr($hash, 8, 4) . '-' . substr($hash, 12, 4) . '-' . substr($hash, 16, 4) . '-' . substr($hash, 20, 12);
	}

	private function version(): string {
		$text = @file_get_contents($this->root . '/etc/version', length: 129);
		$text = is_string($text) ? trim($text) : '';
		return preg_match('/\A[A-Za-z0-9._+-]{1,64}\z/', $text) === 1 ? $text : '';
	}
}
