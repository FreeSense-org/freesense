<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Service;

use DOMDocument;
use DOMXPath;
use FreeSense\CaptivePortal\Portal\PortalBroker;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalFiles;
use FreeSense\CaptivePortal\Runtime\Accounting;
use FreeSense\CaptivePortal\Runtime\ClientRules;
use FreeSense\CaptivePortal\Runtime\SessionManager;
use FreeSense\CaptivePortal\XmlText;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Management\TransportSockets;
use FreeSense\Network\Diagnostics\SocketTable;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/**
 * Bring the portal runtime to the saved configuration: the broker and the FastCGI pool, one listener per enabled zone, the
 * static permissions and the kept sessions. Enforcement itself is part of the firewall policy, so a zone is blocked even
 * while none of this runs.
 */
final readonly class PortalService {
	public const string RUN = '/var/run/freesense-portal';
	private const string NGINX = '/usr/local/sbin/nginx';
	private const string FCGIWRAP = '/usr/local/sbin/fcgiwrap';

	private PrivateServiceState $state;

	public function __construct(private ConfigurationStore $store, private PortalRuntime $runtime) {
		if (PHP_OS !== 'FreeBSD') throw new RuntimeException('The captive portal requires FreeBSD.');
		if (CommandOutput::read(['/usr/local/libexec/freesense-management-account', 'fsportal'], 128)->exitCode !== 0) {
			throw new RuntimeException('The captive portal account is unavailable.');
		}
		foreach ([self::RUN, self::RUN . '/zones'] as $directory) self::shared($directory);
		$this->state = new PrivateServiceState(self::RUN . '/control');
	}

	public static function forStore(ConfigurationStore $store): self {
		return new self($store, PortalRuntime::forStore($store));
	}

	/** A directory the portal account may read but not change. */
	private static function shared(string $directory): void {
		if (!is_dir($directory) && !@mkdir($directory, 0750) && !is_dir($directory)) throw new RuntimeException('Cannot create the portal directory.');
		if (is_link($directory) || fileowner($directory) !== 0 || !chgrp($directory, 'fsportal') || !chmod($directory, 0750)) {
			throw new RuntimeException('The portal directory has unexpected ownership.');
		}
	}

	private function child(string $name): PrivateServiceState {
		return new PrivateServiceState($this->state->directory . '/' . $name);
	}

	private function broker(): SupervisedDaemon {
		$php = realpath('/usr/local/bin/php') ?: '/usr/local/bin/php';
		return new SupervisedDaemon($this->child('broker'), $php, ['/usr/local/sbin/freesense-portal', 'broker']);
	}

	private function pool(): SupervisedDaemon {
		return new SupervisedDaemon($this->child('fcgi'), self::FCGIWRAP, ['-c', '8', '-p', PortalNginxConfig::CGI], 'fsportal');
	}

	private function server(string $zone): SupervisedDaemon {
		$arguments = ['-e', '/dev/null', '-c', $this->state->directory . "/$zone.conf"];
		return new SupervisedDaemon($this->child("zone-$zone"), self::NGINX, $arguments,
			processTitle: 'nginx: master process ' . self::NGINX . ' ' . implode(' ', $arguments));
	}

	/**
	 * @param ?string $only one zone, or every zone
	 * @param bool $boot the kernel holds no portal rules or pipes; kept sessions are loaded again or ended
	 * @return array{state:string,message:string}
	 */
	public function apply(?string $only = null, bool $boot = false): array {
		return $this->state->exclusive(function () use ($only, $boot): array {
			$doc = $this->store->document();
			$zones = PortalConfig::zones($doc);
			$started = [];
			foreach ($this->runtime->db->query('SELECT zone, zoneid FROM zones') as $row) $started[(string)$row['zone']] = (int)$row['zoneid'];
			$enabled = array_keys(array_filter($zones, static fn($zone): bool => PortalConfig::has($zone, 'enable')));
			$failures = [];
			if ($enabled !== []) {
				$this->runtime->filter->prepare();
				$this->startShared();
			}
			foreach (array_unique([...array_keys($zones), ...array_keys($started)]) as $name) {
				$name = (string)$name;
				if ($only !== null && $name !== $only) continue;
				try {
					$id = isset($zones[$name]) ? (int)PortalConfig::text($zones[$name], 'zoneid') : 0;
					if (!in_array($name, $enabled, true) || ($started[$name] ?? $id) !== $id) $this->down($doc, $name, $started[$name] ?? null);
					if (in_array($name, $enabled, true)) $this->up($doc, $name, $id, !isset($started[$name]), $boot);
				} catch (Throwable $error) {
					$failures[] = "$name: " . $error->getMessage();
					$this->runtime->log->line($name, 'Could not apply the zone: ' . $error->getMessage());
				}
			}
			if ($enabled === [] && $this->runtime->db->query('SELECT 1 FROM zones') === []) $this->stopShared();
			if ($failures !== []) throw new RuntimeException(implode(' ', $failures));
			return ['state' => $enabled === [] ? 'stopped' : 'running', 'message' => $enabled === [] ? 'No captive portal zone is enabled.' : 'Captive portal applied.'];
		});
	}

	private function startShared(): void {
		$broker = $this->broker();
		$sockets = new TransportSockets(self::RUN, group: 'fsportal');
		if ($broker->pid() === null) {
			@unlink(PortalBroker::SOCKET);
			$broker->start(fn(int $pid): bool => $sockets->ready('broker.sock', $pid, 'fsportal'));
		}
		$pool = $this->pool();
		if ($pool->pid() === null) {
			@unlink(self::RUN . '/fcgi.sock');
			$sockets->start($pool, 'fcgi.sock');
		}
	}

	private function stopShared(): void {
		$this->pool()->stop();
		$this->broker()->stop();
		@unlink(self::RUN . '/fcgi.sock');
		@unlink(PortalBroker::SOCKET);
	}

	private function up(DOMDocument $doc, string $zone, int $id, bool $new, bool $boot): void {
		$runtime = $this->runtime;
		$element = PortalConfig::zone($doc, $zone);
		$id = SessionManager::zoneId($doc, $zone);
		if ($boot && !PortalConfig::has($element, 'preservedb')) {
			$this->purgeSessions($zone, $id);
			$new = true;
		}
		$runtime->db->query('INSERT OR REPLACE INTO zones (zone, zoneid) VALUES (?, ?)', [$zone, $id]);
		// Pass-through and allowed entries, then the kept sessions: pipes and rules are gone after a restart.
		$runtime->entries->sync($doc, $zone, $id, true, $boot);
		foreach ($runtime->sessions->sessions($zone) as $row) {
			try {
				$runtime->sessions->load($doc, $zone, $row);
			} catch (Throwable $error) {
				$runtime->sessions->disconnect($doc, $zone, $row, SessionManager::CAUSE_NAS_REQUEST);
				$runtime->log->line($zone, 'Ended a session that could not be restored: ' . $error->getMessage());
			}
		}
		$this->listen($doc, $zone, $id);
		if ($new || $boot) $runtime->accounting->send($doc, $zone, Accounting::ON);
	}

	private function listen(DOMDocument $doc, string $zone, int $id): void {
		$element = PortalConfig::zone($doc, $zone);
		$addresses = array_values(array_filter(array_column(ZoneNetwork::interfaces($doc, $zone), 'address')));
		if ($addresses === []) throw new RuntimeException('No zone interface has a static IPv4 address.');
		$base = self::RUN . "/zones/$zone";
		foreach ([$base, "$base/www", "$base/tmp"] as $directory) self::shared($directory);
		$this->publishFiles($doc, $zone, "$base/www");
		$temporary = "$base/tmp";
		$ports = ZoneNetwork::ports($id);
		$tls = null;
		if (PortalConfig::has($element, 'httpslogin')) {
			$tls = $this->certificate($doc, $zone, PortalConfig::text($element, 'certref'));
		}
		$limit = (int)PortalConfig::text($element, 'maxprocperip') ?: 10;
		$config = PortalNginxConfig::render($zone, $addresses, $ports['http'], $ports['https'], $tls, "$base/www", $temporary, self::RUN . '/fcgi.sock', $limit);
		if ($tls !== null) $config .= '# certificate ' . hash_file('sha256', $tls['certificate']) . "\n";
		$file = $this->state->directory . "/$zone.conf";
		$server = $this->server($zone);
		$targets = array_map(static fn(string $address): string => "$address:{$ports['http']}", $addresses);
		if ($tls !== null) $targets = [...$targets, ...array_map(static fn(string $address): string => "$address:{$ports['https']}", $addresses)];
		if ($server->pid() !== null && is_file($file) && hash_equals(hash('sha256', $config), hash_file('sha256', $file))) return;
		$server->stop();
		PrivateFile::replace($file, $config);
		if (CommandOutput::read([self::NGINX, '-t', '-q', '-e', '/dev/null', '-c', $file], 1024)->exitCode !== 0) {
			throw new RuntimeException('The portal web server rejected its configuration.');
		}
		$server->start(fn(int $pid): bool => self::listening($pid, $targets));
	}

	/** Every listening socket of this server is one of the zone's exact address and port pairs, and all of them are open. */
	private static function listening(int $master, array $targets): bool {
		$facts = new SystemInfo();
		$pids = [$master, ...array_column((new ProcessLookup($facts))->find(['ppid' => $master, 'comm' => 'nginx']), 'pid')];
		$seen = [];
		foreach ([...$facts->sockets('inet'), ...$facts->sockets('inet6')] as $socket) {
			if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'tcp') || !in_array($socket['pid'], $pids, true)) continue;
			$local = SocketTable::endpoint($socket['local']);
			if (!in_array($local, $targets, true)) return false;
			$seen[$local] = true;
		}
		return count($seen) === count($targets);
	}

	/** @return array{certificate:string,key:string} */
	private function certificate(DOMDocument $doc, string $zone, string $refid): array {
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/cert') as $record) {
			if (XmlText::of($record, 'refid') !== $refid) continue;
			$crt = base64_decode(XmlText::of($record, 'crt'), true);
			$key = base64_decode(XmlText::of($record, 'prv'), true);
			if (!$crt || !$key) break;
			$caref = XmlText::of($record, 'caref');
			for ($depth = 0; $caref !== '' && $depth < 8; ++$depth) {
				$next = '';
				foreach ($path->query('/freesense/ca') as $authority) {
					if (XmlText::of($authority, 'refid') !== $caref) continue;
					$crt = rtrim($crt) . "\n" . base64_decode(XmlText::of($authority, 'crt'));
					$next = XmlText::of($authority, 'caref');
					break;
				}
				$caref = $next;
			}
			$files = ['certificate' => $this->state->directory . "/$zone.crt", 'key' => $this->state->directory . "/$zone.key"];
			PrivateFile::replace($files['certificate'], rtrim($crt) . "\n");
			PrivateFile::replace($files['key'], rtrim($key) . "\n");
			return $files;
		}
		throw new RuntimeException('The HTTPS certificate of the zone is unavailable.');
	}

	/** The File Manager files and images, as static files of the zone's server. */
	private function publishFiles(DOMDocument $doc, string $zone, string $directory): void {
		$wanted = [];
		foreach (PortalFiles::listing($doc, $zone) as $file) {
			$bytes = PortalFiles::content($doc, $zone, $file['name']);
			if ($bytes !== null && PortalFiles::validName($file['name'])) $wanted[$file['name']] = $bytes;
		}
		foreach (array_diff(scandir($directory) ?: [], ['.', '..'], array_keys($wanted)) as $stale) unlink("$directory/$stale");
		foreach ($wanted as $name => $bytes) {
			PrivateFile::replace("$directory/$name", $bytes);
			chgrp("$directory/$name", 'fsportal');
			chmod("$directory/$name", 0640);
		}
	}

	private function down(DOMDocument $doc, string $zone, ?int $startedId): void {
		$configured = isset(PortalConfig::zones($doc)[$zone]);
		$this->server($zone)->stop();
		if ($startedId === null) return;
		if ($configured && (int)PortalConfig::text(PortalConfig::zone($doc, $zone), 'zoneid') === $startedId) {
			$this->runtime->accounting->send($doc, $zone, Accounting::OFF);
			$this->runtime->sessions->disconnectAll($doc, $zone, SessionManager::CAUSE_NAS_REBOOT, 'ZONE DISABLED');
		}
		$this->purgeSessions($zone, $startedId);
		foreach ($this->runtime->db->query('SELECT anchor FROM anchors WHERE zone = ?', [$zone]) as $row) {
			$this->runtime->filter->load((string)$row['anchor'], '');
		}
		foreach ($this->runtime->pipes->owned($zone) as $pipe) {
			$this->runtime->filter->deletePipe((int)$pipe['pipeno']);
			$this->runtime->filter->deletePipe((int)$pipe['pipeno'] + 1);
		}
		foreach (['anchors', 'pipes', 'zones', 'attempts', ...($configured ? [] : ['credits', 'voucher_used', 'voucher_active'])] as $table) {
			$this->runtime->db->query("DELETE FROM $table WHERE zone = ?", [$zone]);
		}
	}

	/** Drop what is left of the sessions without their configuration: rules, states, pipes and rows. */
	private function purgeSessions(string $zone, int $zoneId): void {
		foreach ($this->runtime->sessions->sessions($zone) as $row) {
			$this->runtime->filter->load(ClientRules::sessionAnchor($zoneId, (string)$row['ip']), '');
			$this->runtime->filter->killStates((string)$row['ip']);
			$number = $this->runtime->pipes->release($zone, 'session:' . $row['sessionid']);
			if ($number !== null) {
				$this->runtime->filter->deletePipe($number);
				$this->runtime->filter->deletePipe($number + 1);
			}
			$this->runtime->db->query('DELETE FROM sessions WHERE zone = ? AND sessionid = ?', [$zone, $row['sessionid']]);
		}
	}

	/** The minute pass and the five minute hostname refresh. */
	public function prune(): void {
		$this->state->exclusive(function (): void {
			$this->runtime->pruner->prune($this->store->document());
		});
	}

	public function resolve(): void {
		$this->state->exclusive(function (): void {
			$doc = $this->store->document();
			foreach (PortalConfig::zones($doc) as $name => $zone) {
				if (PortalConfig::has($zone, 'enable')) $this->runtime->entries->refreshHostnames($doc, $name, SessionManager::zoneId($doc, $name));
			}
		});
	}

	/** @return array<string,bool> whether each started zone's listener runs */
	public function status(): array {
		return $this->state->exclusive(function (): array {
			$status = [];
			foreach ($this->runtime->db->query('SELECT zone FROM zones') as $row) {
				$status[(string)$row['zone']] = $this->server((string)$row['zone'])->pid() !== null && $this->broker()->pid() !== null;
			}
			return $status;
		});
	}

	public function stop(): void {
		$this->state->exclusive(function (): void {
			foreach ($this->runtime->db->query('SELECT zone FROM zones') as $row) $this->server((string)$row['zone'])->stop();
			$this->stopShared();
		});
	}
}
