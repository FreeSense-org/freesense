<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\System\CommandOutput;
use FreeSense\System\DnsGatewayCatalog;
use FreeSense\System\GeneralApply;
use FreeSense\System\GeneralSettings;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Owner of the PPP client links (PPPoE, PPTP, L2TP, PPP modem) of assigned interfaces, and of their link up/down events.
 * Replaces the pinned interface_ppps_configure(), ppp-linkup, ppp-linkdown and ppp-uptime.sh: it writes the mpd5
 * configuration from the stored `ppps/ppp` record, starts one mpd5 per interface and, when mpd5 reports the link,
 * records the addresses, the learned DNS servers and their host routes and rewrites the resolver configuration.
 * The IPv4 default route of a PPP WAN is installed and removed by mpd5 itself (`set iface route default`, as pinned).
 */
final readonly class PppLink {
	public const string STATE = '/var/run/freesense-ppp';
	public const array MODES = ['pppoe', 'pptp', 'l2tp', 'ppp'];

	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(),
		private Closure $command = CommandOutput::read(...), private ?Closure $resolve = null, private string $root = '') {}

	public function instance(DOMDocument $doc, string $role): MpdInstance {
		$ppp = self::record($doc, $role);
		return new MpdInstance('/var/etc/freesense-ppp/' . $role, '/var/run/freesense-ppp-' . $role . '.pid', $ppp['type'] . 'client', 'ppp',
			command: $this->command);
	}

	/** The enabled interfaces whose IPv4 type is a PPP mode, in configuration order. @return list<string> */
	public static function roles(DOMDocument $doc): array {
		$roles = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*') as $element) {
			if ($element instanceof DOMElement && InterfaceBinding::validRole($element->tagName)
				&& in_array(PppLinks::text($element, 'ipaddr'), self::MODES, true) && PppLinks::text($element, 'enable') !== null) {
				$roles[] = $element->tagName;
			}
		}
		return $roles;
	}

	/** @return array<string,string> the stored record of the interface's PPP device (decoded secrets) */
	public static function record(DOMDocument $doc, string $role): array {
		$element = self::iface($doc, $role);
		$device = PppLinks::text($element, 'if') ?? '';
		$ppp = PppLinks::forDevice($doc, $device);
		if ($ppp === null || ($ppp['type'] ?? '') !== PppLinks::text($element, 'ipaddr')) {
			throw new InvalidArgumentException("Can't find PPP config for $device.");
		}
		return $ppp;
	}

	/** Pure: the configuration this interface needs with the given observed facts. */
	public function config(DOMDocument $doc, string $role, array $devices): PppClientConfig {
		$ppp = self::record($doc, $role);
		$fields = [];
		foreach (self::iface($doc, $role)->childNodes as $child) {
			if ($child instanceof DOMElement && in_array($child->tagName, ['descr', 'mtu', 'ipaddrv6'], true)) {
				$fields[$child->tagName] = $child->textContent;
			}
		}
		$ports = array_map(static fn(string $port): string => self::carpPort($doc, $port)['device'] ?? $port,
			array_values(array_filter(explode(',', $ppp['ports'] ?? ''), static fn(string $port): bool => $port !== '')));
		// A CARP virtual IP port is the device that carries the address.
		$ppp['ports'] = implode(',', $ports);
		$mtus = [];
		foreach ($ports as $port) {
			if (isset($devices[$port]['mtu'])) {
				$mtus[$port] = (int)$devices[$port]['mtu'];
			}
		}
		$locals = $peers = [];
		if (in_array($ppp['type'], ['pptp', 'l2tp'], true)) {
			$configured = explode(',', $ppp['localip'] ?? '');
			$gateways = explode(',', $ppp['gateway'] ?? '');
			foreach ($ports as $i => $port) {
				$local = trim($configured[$i] ?? '');
				$locals[] = $local !== '' ? $local : ($devices[$port]['inet'][0]['address'] ?? '0.0.0.0');
				$peer = trim($gateways[$i] ?? '');
				if ($peer !== '' && filter_var($peer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
					$peer = ($this->resolve ?? gethostbyname(...))($peer);
				}
				$peers[] = $peer;
			}
		}
		return new PppClientConfig($role, $ppp, $fields, $mtus, $role === 'wan', GeneralSettings::fromDocument($doc)->dnsAllowOverride, $locals, $peers);
	}

	/** Bring one interface's link up with the saved settings (restarts mpd5 when its configuration changed). */
	public function configure(DOMDocument $doc, string $role): string {
		if (!in_array($role, self::roles($doc), true)) {
			$this->stop($role);
			return "The $role interface does not use PPP; its link is stopped.";
		}
		$ppp = self::record($doc, $role);
		$backup = $this->carpBackup($doc, $role);
		if ($backup !== null) {
			// 1.2 rc.carpbackup: the link of a CARP virtual IP runs on the master only.
			$this->stop($role);
			return "The $role link waits: its CARP virtual IP is $backup.";
		}
		$devices = $this->collector->collect()->devices;
		$config = $this->config($doc, $role, $devices);
		foreach ($config->ports() as $i => $port) {
			if ($ppp['type'] === 'ppp') {
				if (!file_exists($port)) {
					throw new RuntimeException("Device $port does not exist. PPP link cannot start without the modem device.");
				}
				continue;
			}
			if (!isset($devices[$port])) {
				throw new RuntimeException("The link port $port is not present.");
			}
			if (in_array($ppp['type'], ['pptp', 'l2tp'], true)) {
				$local = trim(explode(',', $ppp['localip'] ?? '')[$i] ?? '');
				$subnet = trim(explode(',', $ppp['subnet'] ?? '')[$i] ?? '');
				if ($local !== '' && $subnet !== '') {
					$this->run(['/sbin/ifconfig', $port, 'inet', "$local/$subnet"]);
				}
			}
			$this->run(['/sbin/ifconfig', $port, 'up']);
			if ($ppp['type'] === 'pppoe') {
				// Follow a MAC address change of the parent port (pinned setautosrc).
				$this->run(['/usr/sbin/ngctl', 'msg', str_replace('.', '_', $port) . ':', 'setautosrc', '1'], false);
			}
		}
		$files = ['mpd.conf' => $config->render()];
		$instance = $this->instance($doc, $role);
		$restarted = $instance->apply($files);
		if ($ppp['type'] === 'ppp') {
			$this->linkModemScript($instance->directory);
		}
		return $restarted ? "Started the {$ppp['if']} link of $role." : "The {$ppp['if']} link of $role is already running with these settings.";
	}

	/**
	 * The CARP virtual IP a `_vip<id>` link port names, with the device that carries it, or null for an ordinary port.
	 * @return array{device:string,vhid:int}|null
	 */
	public static function carpPort(DOMDocument $doc, string $port): ?array {
		$id = VirtualIp::parentId($port);
		if ($id === null) {
			return null;
		}
		foreach (VirtualIps::entries($doc) as $vip) {
			if ($vip['id'] === $id && $vip['mode'] === 'carp') {
				try {
					return ['device' => InterfaceBinding::forRole($doc, $vip['role'])->device, 'vhid' => (int)$vip['vhid']];
				} catch (InvalidArgumentException) {
					return null;
				}
			}
		}
		return null;
	}

	/** The CARP state (BACKUP or INIT) that keeps this interface's link down, or null when it may run. */
	private function carpBackup(DOMDocument $doc, string $role): ?string {
		$ppp = self::record($doc, $role);
		foreach (explode(',', $ppp['ports'] ?? '') as $port) {
			$carp = self::carpPort($doc, $port);
			if ($carp === null) {
				continue;
			}
			$state = (new CarpStatus($this->command))->states($carp['device'])[$carp['vhid']] ?? 'INIT';
			if ($state !== 'MASTER') {
				return $state;
			}
		}
		return null;
	}

	/** Interfaces whose PPP link uses this CARP virtual IP as a port. @return list<string> */
	public static function rolesOnCarp(DOMDocument $doc, string $device, int $vhid): array {
		$roles = [];
		foreach (self::roles($doc) as $role) {
			try {
				$ports = explode(',', self::record($doc, $role)['ports'] ?? '');
			} catch (InvalidArgumentException) {
				continue;
			}
			foreach ($ports as $port) {
				if (self::carpPort($doc, $port) === ['device' => $device, 'vhid' => $vhid]) {
					$roles[] = $role;
					break;
				}
			}
		}
		return $roles;
	}

	public function stop(string $role): void {
		if (!InterfaceBinding::validRole($role)) {
			throw new InvalidArgumentException('Unknown interface.');
		}
		foreach (['pppoe', 'pptp', 'l2tp', 'ppp'] as $type) {
			try {
				(new MpdInstance('/var/etc/freesense-ppp/' . $role, '/var/run/freesense-ppp-' . $role . '.pid', $type . 'client', 'ppp',
					command: $this->command))->stop();
			} catch (RuntimeException $error) {
				if (str_contains($error->getMessage(), 'different mpd5')) {
					continue;
				}
				throw $error;
			}
		}
	}

	/** @return list<array<string,mixed>> */
	public function status(DOMDocument $doc): array {
		$rows = [];
		foreach (self::roles($doc) as $role) {
			try {
				$ppp = self::record($doc, $role);
				$running = $this->instance($doc, $role)->pid() !== null;
			} catch (Throwable) {
				$rows[] = ['role' => $role, 'running' => false, 'state' => 'unavailable'];
				continue;
			}
			$state = $this->linkState($ppp['if']);
			$rows[] = ['role' => $role, 'device' => $ppp['if'], 'type' => $ppp['type'], 'running' => $running,
				'state' => !$running ? 'stopped' : ($state === null ? 'connecting' : 'up')] + ($state ?? []);
		}
		return $rows;
	}

	public function linkState(string $device): ?array {
		$path = $this->root . self::STATE . '/' . $device . '.json';
		$raw = is_file($path) ? file_get_contents($path, length: 8192) : false;
		$data = is_string($raw) ? json_decode($raw, true) : null;
		return is_array($data) ? array_intersect_key($data, array_flip(['local', 'remote', 'dns', 'since', 'local6', 'remote6'])) : null;
	}

	/**
	 * Status > Interfaces: whether the link is up, since when, and the cumulative uptime of the pinned "Uptime logging"
	 * option (logged sessions plus the current one). Reads only the world-readable state files.
	 * @return array{state:string,since:?int,uptime:?int,total:?int,local:?string,remote:?string}
	 */
	public static function uptime(string $device, string $root = '', ?int $now = null): array {
		$now ??= time();
		$link = (new self(root: $root))->linkState($device);
		$since = is_int($link['since'] ?? null) && isset($link['local']) ? $link['since'] : null;
		$total = null;
		$log = $root . '/var/db/freesense-ppp/' . $device . '.log';
		if (InterfaceBinding::validDevice($device) && is_file($log)) {
			$total = 0;
			foreach (preg_split('/\R/', (string)file_get_contents($log, length: 1048576), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $line) {
				if (preg_match('/\A\S+ ([0-9]{1,10})\z/', trim($line), $m) === 1) {
					$total += (int)$m[1];
				}
			}
			$total += $since === null ? 0 : max(0, $now - $since);
		}
		return ['state' => $since === null ? 'down' : 'up', 'since' => $since, 'uptime' => $since === null ? null : max(0, $now - $since),
			'total' => $total, 'local' => $link['local'] ?? null, 'remote' => $link['remote'] ?? null];
	}

	/**
	 * mpd5 up-script: `iface inet local/len remote authname ['dns1 a'] ['dns2 b'] peer`, or `iface inet6 local%if remote%if authname peer`.
	 * @param list<string> $args
	 */
	public function linkUp(DOMDocument $doc, array $args): string {
		[$device, $proto, $local, $remote] = self::hookArgs($doc, $args);
		$state = $this->linkState($device) ?? [];
		$state['since'] ??= time();
		if ($proto === 'inet6') {
			$state['local6'] = $local;
			$state['remote6'] = $remote;
			$this->saveState($device, $state);
			syslog(LOG_NOTICE, "$device: IPv6CP up, link-local $local");
			return 'IPv6 link recorded.';
		}
		$dns = [];
		if (GeneralSettings::fromDocument($doc)->dnsAllowOverride) {
			foreach (array_slice($args, 5, 2) as $arg) {
				if (preg_match('/\Adns[12] ([0-9.]{7,15})\z/', $arg, $m) === 1 && filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
					$dns[] = $m[1];
				}
			}
		}
		foreach ($dns as $server) {
			if (!$this->run(['/sbin/route', '-q', 'change', $server, $remote], false)) {
				$this->run(['/sbin/route', '-q', 'add', $server, $remote], false);
			}
		}
		$this->writeFile(self::nameserverFile($device), $dns === [] ? '' : implode("\n", $dns) . "\n");
		$state = ['local' => $local, 'remote' => $remote, 'dns' => $dns, 'since' => $state['since']] + $state;
		$this->saveState($device, $state);
		$this->refreshResolver($doc);
		syslog(LOG_NOTICE, "$device: link up, local $local, remote $remote");
		return 'Link recorded.';
	}

	/**
	 * After a link event (and outside the configuration lock) the gateway monitor and the static routes of this interface are
	 * refreshed, as the pinned `interface newip` and vpn-linkup-l2tp-route did. Returns which owners apply to the device.
	 * IPv6 over PPP (pinned ppp-ipv6): when the interface's IPv6 type is DHCPv6 or SLAAC with "Use IPv4 connectivity as parent
	 * interface", the DHCPv6 client (D1, dhcpcd) is re-applied so it runs on the PPP device while the link is up.
	 * @return array{gateways:bool,routes:bool,ipv6:bool}
	 */
	public static function routingFollowers(DOMDocument $doc, string $device, string $proto = 'inet'): array {
		$role = PppLinks::role($doc, $device);
		if ($role === null) {
			return ['gateways' => false, 'routes' => false, 'ipv6' => false];
		}
		$ipv6 = self::ipv6OverPpp($doc, $role);
		if ($proto !== 'inet') {
			return ['gateways' => false, 'routes' => false, 'ipv6' => $ipv6];
		}
		$path = new DOMXPath($doc);
		// The interface's own dynamic gateway (RoutingLinks::pppIpv4(), 1.2 name `<ROLE>_<TYPE>`) is always monitored.
		$gateways = [strtoupper($role) . '_' . strtoupper((string)PppLinks::text(self::iface($doc, $role), 'ipaddr'))];
		foreach ($path->query('/freesense/gateways/gateway_item') as $item) {
			if ($item instanceof DOMElement && PppLinks::text($item, 'interface') === $role && PppLinks::text($item, 'disabled') === null) {
				$gateways[] = (string)PppLinks::text($item, 'name');
			}
		}
		$routes = false;
		foreach ($path->query('/freesense/staticroutes/route/gateway') as $gateway) {
			$routes = $routes || in_array(trim($gateway->textContent), $gateways, true);
		}
		$routes = $routes || $path->query('/freesense/static_routing/route[gateway="' . $role . '4"]')->length > 0;
		return ['gateways' => $gateways !== [], 'routes' => $routes, 'ipv6' => $ipv6];
	}

	/** The interface runs its DHCPv6/SLAAC client over the PPP link (1.2 `dhcp6usev4iface` / `slaacusev4iface`). */
	public static function ipv6OverPpp(DOMDocument $doc, string $role): bool {
		$element = self::iface($doc, $role);
		$mode = PppLinks::text($element, 'ipaddrv6');
		return in_array(PppLinks::text($element, 'ipaddr'), self::MODES, true)
			&& (($mode === 'dhcp6' && PppLinks::text($element, 'dhcp6usev4iface') !== null) || ($mode === 'slaac' && PppLinks::text($element, 'slaacusev4iface') !== null));
	}

	/**
	 * The device the IPv6 client of a PPP interface runs on (pinned interface_dhcpv6_configure() with PPP): the PPP device when
	 * IPv6 uses the IPv4 connectivity, otherwise the first link port (the parent). Null for a non-PPP interface.
	 */
	public static function ipv6Device(DOMDocument $doc, string $role): ?string {
		$element = self::iface($doc, $role);
		if (!in_array(PppLinks::text($element, 'ipaddr'), self::MODES, true)) {
			return null;
		}
		if (self::ipv6OverPpp($doc, $role)) {
			return PppLinks::text($element, 'if');
		}
		return PppInterface::port($doc, $element);
	}

	/** Run the followers chosen by routingFollowers(); each takes the configuration lock itself. */
	public function refreshRouting(array $followers): array {
		$done = [];
		if ($followers['gateways'] ?? false) {
			$this->run(['/usr/local/sbin/freesense-gateway-monitor', 'stop'], false);
			$done[] = $this->run(['/usr/local/sbin/freesense-gateway-monitor', 'start'], false) ? 'gateway monitor restarted' : 'gateway monitor did not restart';
		}
		if ($followers['ipv6'] ?? false) {
			$done[] = $this->run(['/usr/local/sbin/freesense-dhcp6-client', 'apply'], false) ? 'DHCPv6 client re-applied' : 'DHCPv6 client did not re-apply';
		}
		if ($followers['routes'] ?? false) {
			$done[] = $this->run(['/usr/local/sbin/freesense-static-routes', 'start'], false) ? 'static routes replayed' : 'static routes did not replay';
		}
		return $done;
	}

	/** mpd5 down-script, same arguments as linkUp(). */
	public function linkDown(DOMDocument $doc, array $args): string {
		[$device, $proto, $local] = self::hookArgs($doc, $args);
		$state = $this->linkState($device) ?? [];
		if ($proto === 'inet6') {
			unset($state['local6'], $state['remote6']);
			$this->saveState($device, $state);
			return 'IPv6 link removed.';
		}
		if (isset($state['since']) && is_int($state['since']) && $this->uptimeLogged($doc, $device)) {
			$this->appendUptime($device, time() - $state['since']);
		}
		// States of the old address can never match again (pinned rc.kill_states).
		if ($local !== '') {
			$this->run(['/sbin/pfctl', '-k', '0.0.0.0/0', '-k', $local . '/32'], false);
			$this->run(['/sbin/pfctl', '-k', $local . '/32'], false);
		}
		foreach (($state['dns'] ?? []) as $server) {
			if (is_string($server) && filter_var($server, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
				$this->run(['/sbin/route', '-q', 'delete', $server], false);
			}
		}
		$file = $this->root . self::nameserverFile($device);
		if (is_file($file)) {
			unlink($file);
		}
		$stateFile = $this->root . self::STATE . '/' . $device . '.json';
		if (is_file($stateFile)) {
			unlink($stateFile);
		}
		$this->refreshResolver($doc);
		syslog(LOG_NOTICE, "$device: link down");
		return 'Link removed.';
	}

	/** @return array{0:string,1:string,2:string,3:string} device, protocol, local address (no prefix, no scope), remote */
	private static function hookArgs(DOMDocument $doc, array $args): array {
		$device = $args[0] ?? '';
		$proto = $args[1] ?? '';
		if (!InterfaceBinding::validDevice($device) || !in_array($proto, ['inet', 'inet6'], true)) {
			throw new InvalidArgumentException('Unexpected PPP link event.');
		}
		if (PppLinks::forDevice($doc, $device) === null || PppLinks::role($doc, $device) === null) {
			throw new InvalidArgumentException("The PPP device $device is not assigned.");
		}
		$local = explode('%', explode('/', $args[2] ?? '')[0])[0];
		$remote = explode('%', $args[3] ?? '')[0];
		$family = $proto === 'inet' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
		if (($local !== '' && filter_var($local, FILTER_VALIDATE_IP, $family) === false)
			|| ($remote !== '' && filter_var($remote, FILTER_VALIDATE_IP, $family) === false)) {
			throw new InvalidArgumentException('Unexpected PPP link addresses.');
		}
		return [$device, $proto, $local, $remote];
	}

	public static function nameserverFile(string $device): string {
		return '/var/etc/nameserver_' . $device;
	}

	private function uptimeLogged(DOMDocument $doc, string $device): bool {
		foreach ((new DOMXPath($doc))->query('/freesense/ppps/ppp') as $element) {
			if ($element instanceof DOMElement && PppLinks::text($element, 'if') === $device) {
				return PppLinks::text($element, 'uptime') !== null;
			}
		}
		return false;
	}

	/** The cumulative uptime log of the pinned "Uptime logging" option. */
	private function appendUptime(string $device, int $seconds): void {
		$directory = $this->root . '/var/db/freesense-ppp';
		if (!is_dir($directory)) {
			mkdir($directory, 0700, true);
		}
		file_put_contents($directory . '/' . $device . '.log', date('Y.m.d-H:i:s') . ' ' . max(0, $seconds) . "\n", FILE_APPEND);
	}

	private function refreshResolver(DOMDocument $doc): void {
		if ($this->root !== '') {
			return;
		}
		try {
			(new GeneralApply())->apply($doc, GeneralSettings::fromDocument($doc), DnsGatewayCatalog::fromDocument($doc));
		} catch (Throwable) {
			syslog(LOG_WARNING, 'PPP: the resolver configuration could not be rewritten after a link change.');
		}
	}

	private function saveState(string $device, array $state): void {
		$this->writeFile(self::STATE . '/' . $device . '.json', json_encode($state, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
	}

	private function writeFile(string $path, string $text): void {
		$path = $this->root . $path;
		if (!is_dir(dirname($path)) && !mkdir(dirname($path), 0755, true) && !is_dir(dirname($path))) {
			throw new RuntimeException('Cannot create the PPP state directory.');
		}
		$temp = $path . '.new';
		if (file_put_contents($temp, $text) !== strlen($text) || !chmod($temp, 0644) || !rename($temp, $path)) {
			throw new RuntimeException('Cannot write the PPP link state.');
		}
	}

	/** mpd5 looks for the modem chat script next to its configuration. */
	private function linkModemScript(string $directory): void {
		foreach (['/usr/local/etc/mpd5/mpd.script', '/usr/local/etc/mpd5/mpd.script.sample'] as $script) {
			if (is_file($script) && !file_exists($directory . '/mpd.script')) {
				symlink($script, $directory . '/mpd.script');
				return;
			}
		}
	}

	private function run(array $argv, bool $required = true): bool {
		$ok = ($this->command)($argv, 4096)->exitCode === 0;
		if (!$ok && $required) {
			throw new RuntimeException('Cannot prepare the PPP link port: ' . implode(' ', array_slice($argv, 0, 3)) . '.');
		}
		return $ok;
	}

	private static function iface(DOMDocument $doc, string $role): DOMElement {
		if (!InterfaceBinding::validRole($role)) {
			throw new InvalidArgumentException('Unknown interface.');
		}
		$element = (new DOMXPath($doc))->query('/freesense/interfaces/' . $role)->item(0);
		return $element instanceof DOMElement ? $element : throw new InvalidArgumentException('Unknown interface.');
	}
}
