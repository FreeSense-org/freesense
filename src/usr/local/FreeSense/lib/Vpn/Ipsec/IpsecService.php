<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/**
 * The native IPsec owner (replaces ipsec_configure() and strongswanrc): writes strongswan.conf, swanctl.conf and the
 * credential files under /var/etc/ipsec, sets the filter-mode and async-crypto sysctls, brings enc0 up or down, creates
 * the VTI devices, runs charon under daemon(8) with one service lock, and loads the configuration with swanctl. Stops
 * everything when no phase 1 is enabled. Boot, the apply command of the WebUI and the CLI share this class.
 */
final readonly class IpsecService {
	public const string CHARON = '/usr/local/libexec/ipsec/charon';
	public const string SWANCTL = '/usr/local/sbin/swanctl';

	private SupervisedDaemon $daemon;

	public function __construct(
		private PrivateServiceState $state,
		private string $baseDirectory = '/var/etc/ipsec',
		private string $pluginDirectory = '/usr/local/etc/strongswan.d',
		private ViciClient $vici = new ViciClient(),
	) {
		$this->daemon = new SupervisedDaemon($state, self::CHARON, ['--use-syslog']);
	}

	public static function installed(): bool {
		return is_executable(self::CHARON) && is_executable(self::SWANCTL);
	}

	/**
	 * @param array<string,array{gateway:string,next_hop?:string,local_address?:string}> $live gateway group name => live member (IpsecFailover)
	 * @return array{state:string,tunnels:int,log:list<string>,vti:list<string>}
	 */
	public function apply(DOMDocument $document, InterfaceSnapshot $snapshot, array $live = []): array {
		$ipsec = new IpsecSection($document);
		if (!$ipsec->enabled()) {
			$this->stop($snapshot);
			return ['state' => 'stopped', 'tunnels' => 0, 'log' => [], 'vti' => []];
		}
		if (!self::installed()) {
			throw new RuntimeException('The strongSwan package is not installed.');
		}
		$host = new NativeIpsecHost($document, $snapshot, $live);
		$scan = new GatewayScan($ipsec, $host);
		$swanctl = (new SwanctlWriter($this->baseDirectory))->build($document, $ipsec, $scan, $host);
		$formatter = new ConfFormatter();
		$strongswan = $formatter->format((new StrongswanConfWriter($this->baseDirectory))->tree($document, $ipsec, $scan, $host));
		$this->sysctls($ipsec);
		$this->ifconfig(['enc0', 'up'], true);
		$this->writeTree($strongswan, $swanctl);
		$vti = new VtiPlan($ipsec, $scan, $host);
		$existing = array_values(array_filter(array_keys($snapshot->devices), static fn(string $d): bool => preg_match('/\Aipsec[0-9]+\z/', $d) === 1));
		$done = (new VtiInterfaces())->apply($vti, $existing);
		array_push($done, ...(new IpsecRoutes($this->state->directory))->apply(IpsecRoutes::plan($ipsec, $scan, $host)));
		$restart = $this->needsRestart($strongswan);
		if ($restart) {
			$this->daemon->stop(10);
		}
		if ($this->daemon->pid() === null) {
			PrivateFile::replace($this->state->directory . '/strongswan.conf.sha256', hash('sha256', $strongswan));
			$this->daemon->start(fn(int $pid): bool => $this->vici->available(), environment: $this->environment());
		}
		$this->swanctl(['--load-all', '--noprompt']);
		$tunnels = 0;
		foreach ($ipsec->phase1() as $p1) {
			$tunnels += IpsecSection::flag($p1, 'disabled') ? 0 : 1;
		}
		return ['state' => 'running', 'tunnels' => $tunnels, 'log' => array_merge($scan->log, $swanctl->log), 'vti' => $done];
	}

	public function stop(?InterfaceSnapshot $snapshot = null): void {
		$this->daemon->stop(10);
		(new IpsecRoutes($this->state->directory))->apply([]);
		if (is_file($this->state->directory . '/strongswan.conf.sha256')) {
			unlink($this->state->directory . '/strongswan.conf.sha256');
		}
		foreach (array_keys($snapshot?->devices ?? []) as $device) {
			if (preg_match('/\Aipsec[0-9]{1,5}\z/', $device) === 1) {
				$this->ifconfig([$device, 'destroy'], true);
			}
		}
		$this->ifconfig(['enc0', 'down'], true);
	}

	public function running(): bool {
		return $this->daemon->pid() !== null;
	}

	/** Connect (`ike`, `child`) through swanctl, like the pinned ipsec_initiate_by_conid(). */
	public function initiate(string $type, string $conid): void {
		self::requireConnection($conid);
		$this->vici->request('initiate', [$type === 'ike' ? 'ike' : 'child' => $conid, 'timeout' => '5000', 'init-limits' => 'no', 'loglevel' => '-1']);
	}

	/** Disconnect an IKE or child SA by connection name or unique id (ipsec_terminate_by_conid()). */
	public function terminate(string $type, string $conid, string $uniqueid = ''): void {
		$message = ['force' => 'yes', 'timeout' => '-1', 'loglevel' => '-1'];
		if ($uniqueid !== '' && ctype_digit($uniqueid) && (int)$uniqueid > 0) {
			$message[$type === 'ike' ? 'ike-id' : 'child-id'] = $uniqueid;
		} else {
			self::requireConnection($conid);
			$message[$type === 'ike' ? 'ike' : 'child'] = $conid;
		}
		$this->vici->request('terminate', $message);
	}

	public static function requireConnection(string $conid): void {
		if (preg_match('/\Acon(?:-mobile|[0-9]{1,5}(?:_[0-9]{1,5})?)\z/', $conid) !== 1) {
			throw new \InvalidArgumentException('Unknown IPsec connection.');
		}
	}

	/** @return array<string,string> */
	private function environment(): array {
		return ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL' => 'C',
			'STRONGSWAN_CONF' => $this->baseDirectory . '/strongswan.conf', 'SWANCTL_DIR' => $this->baseDirectory];
	}

	private function needsRestart(string $strongswan): bool {
		$file = $this->state->directory . '/strongswan.conf.sha256';
		return $this->daemon->pid() !== null && (!is_file($file) || trim((string)file_get_contents($file)) !== hash('sha256', $strongswan));
	}

	private function writeTree(string $strongswan, SwanctlPlan $plan): void {
		$base = $this->baseDirectory;
		if (!is_dir($base) && !mkdir($base, 0755, true) && !is_dir($base)) {
			throw new RuntimeException('Could not create the IPsec configuration directory.');
		}
		foreach (['x509', 'x509ca', 'x509crl', 'private', 'x509aa', 'x509ocsp', 'x509ac', 'pubkey', 'rsa', 'ecdsa', 'pkcs8', 'pkcs12', 'conf.d'] as $dir) {
			$path = $base . '/' . $dir;
			if (is_dir($path) && !is_link($path)) {
				foreach (scandir($path) ?: [] as $entry) {
					if ($entry !== '.' && $entry !== '..' && is_file($path . '/' . $entry) && !is_link($path . '/' . $entry)) {
						unlink($path . '/' . $entry);
					}
				}
			} elseif (!mkdir($path, 0700)) {
				throw new RuntimeException('Could not create an IPsec credential directory.');
			}
			chmod($path, in_array($dir, ['private', 'x509'], true) ? 0700 : 0755);
		}
		$link = $base . '/strongswan.d';
		if (!is_link($link) || readlink($link) !== $this->pluginDirectory) {
			if (is_link($link) || is_file($link)) {
				unlink($link);
			}
			if (is_dir($this->pluginDirectory) && !symlink($this->pluginDirectory, $link)) {
				throw new RuntimeException('Could not link the strongSwan plugin settings.');
			}
		}
		PrivateFile::replace($base . '/strongswan.conf', $strongswan);
		PrivateFile::replace($base . '/swanctl.conf', $plan->text);
		foreach ($plan->files as $path => $file) {
			if (!str_starts_with($path, $base . '/') || str_contains($path, '..')) {
				throw new RuntimeException('Refusing an IPsec credential path outside the configuration directory.');
			}
			PrivateFile::replace($path, $file['content']);
			chmod($path, $file['mode']);
		}
	}

	private function sysctls(IpsecSection $ipsec): void {
		$mode = $ipsec->text('filtermode') === 'if_ipsec' ? 'if_ipsec' : 'enc';
		$values = Catalog::FILTER_SYSCTLS[$mode] + ['net.inet.ipsec.async_crypto' => $ipsec->text('async_crypto') === 'enabled' ? '1' : '0'];
		foreach ($values as $name => $value) {
			CommandOutput::read(['/sbin/sysctl', $name . '=' . $value], 4096);
		}
	}

	/** @param list<string> $arguments */
	private function ifconfig(array $arguments, bool $tolerant): void {
		$result = CommandOutput::read(['/sbin/ifconfig', ...$arguments], 4096);
		if ($result->exitCode !== 0 && !$tolerant) {
			throw new RuntimeException('ifconfig failed.');
		}
	}

	/** @param list<string> $arguments */
	private function swanctl(array $arguments): void {
		$result = CommandOutput::read([self::SWANCTL, ...$arguments], 1048576, $this->environment());
		if ($result->exitCode !== 0) {
			throw new RuntimeException('swanctl could not load the IPsec configuration.');
		}
	}
}
