<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\PppServer;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Ppp\MpdInstance;
use FreeSense\Network\Ppp\PppLinks;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\GeneralSettings;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Runs the PPPoE servers and the L2TP server from the saved settings (pinned vpn_pppoes_configure(), vpn_l2tp_configure()) and
 * handles their per-session events (pinned vpn-linkup / vpn-linkdown: the login log on local3 and, at logout, the session's
 * states). Each server is one mpd5 instance whose interfaces join the `pppoe` or `l2tp` interface group.
 */
final readonly class PppServers {
	private const string ROOT = '/var/etc/freesense-ppp';

	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(), private Closure $command = CommandOutput::read(...)) {}

	public function pppoeInstance(string $id): MpdInstance {
		return new MpdInstance(self::ROOT . '/poes' . $id, '/var/run/freesense-ppp-poes' . $id . '.pid', 'poes', 'poes', command: $this->command);
	}

	public function l2tpInstance(): MpdInstance {
		return new MpdInstance(self::ROOT . '/l2tps', '/var/run/freesense-ppp-l2tps.pid', 'l2tps', 'l2tps', command: $this->command);
	}

	/** @return list<string> */
	public static function dns(DOMDocument $doc, string $dns1, string $dns2): array {
		$path = new DOMXPath($doc);
		$lan = null;
		if ($path->evaluate('boolean(/freesense/unbound/enable)') || $path->evaluate('boolean(/freesense/dnsmasq/enable)')) {
			try {
				$lan = InterfaceBinding::forRole($doc, 'lan')->field('ipaddr');
			} catch (InvalidArgumentException) {
				$lan = null;
			}
		}
		$system = [];
		try {
			foreach (GeneralSettings::fromDocument($doc)->dnsServers as $entry) {
				$system[] = $entry->address;
			}
		} catch (Throwable) {
			$system = [];
		}
		return MpdServerConfig::dnsServers($dns1, $dns2, $lan, $system);
	}

	/** @return list<string> what changed */
	public function apply(DOMDocument $doc): array {
		$messages = [];
		$wanted = [];
		foreach (PppoeServers::elements($doc) as $element) {
			$s = PppoeServers::stored($element);
			$id = $s['pppoeid'] ?? '';
			if (!preg_match('/\A[1-9][0-9]{0,3}\z/', $id)) {
				continue;
			}
			$instance = $this->pppoeInstance($id);
			if (($s['mode'] ?? '') !== 'server') {
				$instance->remove();
				continue;
			}
			$wanted[] = 'poes' . $id;
			$device = InterfaceBinding::forRole($doc, $s['interface'] ?? '')->device;
			$files = (new MpdServerConfig(self::dns($doc, $s['dns1'] ?? '', $s['dns2'] ?? '')))->pppoe($s, $device);
			$messages[] = $instance->apply($files) ? "PPPoE server $id started on $device." : "PPPoE server $id is running.";
		}
		foreach (glob(self::ROOT . '/poes*', GLOB_ONLYDIR) ?: [] as $dir) {
			$name = basename($dir);
			if (preg_match('/\Apoes([1-9][0-9]{0,3})\z/', $name, $m) === 1 && !in_array($name, $wanted, true)) {
				$this->pppoeInstance($m[1])->remove();
				$messages[] = "PPPoE server {$m[1]} stopped.";
			}
		}
		$l2tp = L2tpSettings::stored($doc);
		$instance = $this->l2tpInstance();
		if (($l2tp['mode'] ?? '') === 'server') {
			$listen = L2tpSettings::listenAddress($doc, $l2tp['interface'] ?? '') ?? $this->liveAddress($doc, $l2tp['interface'] ?? '');
			$files = (new MpdServerConfig(self::dns($doc, $l2tp['dns1'] ?? '', $l2tp['dns2'] ?? '')))->l2tp($l2tp, $listen);
			$messages[] = $instance->apply($files) ? 'L2TP server started.' : 'L2TP server is running.';
		} else {
			$instance->remove();
		}
		return $messages;
	}

	public function status(DOMDocument $doc): array {
		$rows = [];
		foreach (PppoeServers::elements($doc) as $element) {
			$id = PppLinks::text($element, 'pppoeid') ?? '';
			try {
				$rows['pppoe' . $id] = $this->pppoeInstance($id)->pid() !== null;
			} catch (Throwable) {
				$rows['pppoe' . $id] = false;
			}
		}
		try {
			$rows['l2tp'] = $this->l2tpInstance()->pid() !== null;
		} catch (Throwable) {
			$rows['l2tp'] = false;
		}
		return $rows;
	}

	/**
	 * Server session event from mpd5: `iface inet local remote authname ...`. Logs `login|logout,<poes|l2tps>,<remote>,<user>`
	 * on local3 as pinned (Status > System Logs > PPPoE/L2TP Logins reads it); logout also drops the session's states.
	 */
	public function session(string $kind, bool $up, array $args): void {
		if (!in_array($kind, ['poes', 'l2tps'], true)) {
			throw new InvalidArgumentException('Unknown server.');
		}
		$iface = $args[0] ?? '';
		$remote = explode('/', $args[3] ?? '')[0];
		$user = $args[4] ?? '-';
		// mpd5 runs the up-script before it renames the netgraph interface (native test: `ng0`, later `poes1-1`).
		if (preg_match('/\A(?:poes[0-9]{1,4}-[0-9]{1,5}|l2tps[0-9]{1,5}|ng[0-9]{1,5})\z/', $iface) !== 1) {
			throw new InvalidArgumentException('Unexpected server interface.');
		}
		if (filter_var($remote, FILTER_VALIDATE_IP) === false) {
			$remote = '-';
		}
		$user = preg_replace('/[^A-Za-z0-9._@-]/', '', $user) ?? '-';
		openlog('logger', 0, LOG_LOCAL3);
		syslog(LOG_INFO, 'INFO ' . ($up ? 'login' : 'logout') . ",$kind,$remote,$user");
		closelog();
		if (!$up) {
			($this->command)(['/sbin/pfctl', '-i', $iface, '-Fs'], 4096);
			if ($remote !== '-') {
				($this->command)(['/sbin/pfctl', '-K', $remote . '/32'], 4096);
			}
		}
	}

	/**
	 * Pinned vpn-linkup-l2tp-route: when an L2TP server session interface is itself assigned (Interfaces > Assignments), its
	 * gateways are monitored again and the static routes over them replayed once the session is up. Run outside the lock.
	 * @return array{gateways:bool,routes:bool,ipv6:bool}
	 */
	public static function sessionFollowers(DOMDocument $doc, string $kind, string $iface): array {
		$none = ['gateways' => false, 'routes' => false, 'ipv6' => false];
		if ($kind !== 'l2tps' || preg_match('/\Al2tps[0-9]{1,5}\z/', $iface) !== 1) {
			return $none;
		}
		$path = new DOMXPath($doc);
		$role = null;
		foreach ($path->query('/freesense/interfaces/*') as $element) {
			if ($element instanceof \DOMElement && PppLinks::text($element, 'if') === $iface) {
				$role = $element->tagName;
			}
		}
		if ($role === null) {
			return $none;
		}
		$gateways = [];
		foreach ($path->query('/freesense/gateways/gateway_item') as $item) {
			if ($item instanceof \DOMElement && PppLinks::text($item, 'interface') === $role && PppLinks::text($item, 'disabled') === null) {
				$gateways[] = (string)PppLinks::text($item, 'name');
			}
		}
		$routes = false;
		foreach ($path->query('/freesense/staticroutes/route/gateway') as $gateway) {
			$routes = $routes || in_array(trim($gateway->textContent), $gateways, true);
		}
		return ['gateways' => $gateways !== [], 'routes' => $routes, 'ipv6' => false];
	}

	private function liveAddress(DOMDocument $doc, string $role): ?string {
		try {
			$device = InterfaceBinding::forRole($doc, $role)->device;
			return $this->collector->collect()->devices[$device]['inet'][0]['address'] ?? null;
		} catch (Throwable) {
			return null;
		}
	}
}
