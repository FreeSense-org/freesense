<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Firewall\FilterLog\LogCompression;
use RuntimeException;

/**
 * The syslogd selectors and newsyslog rotation lines of the logs this System writes itself (gateways, routing, wireless, NTP, IPsec, OpenVPN,
 * DHCP and the GUI service), generated from the saved settings: default log level, local logging switch, web server logging, the
 * general rotation policy and each log's own size and retention. The base logs (messages, auth.log) and the logs with a fixed include
 * (resolver, PPP, captive portal, firewall) keep their own rules. The render functions are pure; `apply` writes both files and reloads
 * the stock syslogd, restarting it when the message format changed because that is a command line option.
 */
final class LocalLogFiles {
	public const string SYSLOG_FILE = '/usr/local/etc/syslog.d/freesense-system-logs.conf';
	public const string NEWSYSLOG_FILE = '/usr/local/etc/newsyslog.conf.d/freesense-system-logs.conf';
	private const string FORMAT_MARK = '# format: ';
	/** Log id => the syslogd program names that write it. */
	public const array PROGRAMS = [
		'gateways' => ['dpinger'],
		'wireless' => ['hostapd', 'wpa_supplicant'],
		'routing' => ['routed', 'zebra', 'ospfd', 'ospf6d', 'bgpd', 'watchfrr', 'miniupnpd', 'igmpproxy', 'radvd'],
		'ntp' => ['ntp', 'ntpd', 'ntpdate'],
		'ipsec' => ['charon', 'ipsec_starter', 'swanctl'],
		'openvpn' => ['openvpn'],
		'dhcp' => ['dhcpd', 'dhcrelay', 'dhclient', 'dhcp6c', 'dhcpleases', 'dhcpleases6', 'kea2fib6', 'kea2unbound', 'kea-dhcp4', 'kea-dhcp6', 'kea-dhcp-ddns'],
		'gui' => ['freesense-web', 'freesense-management'],
	];

	/** @param ?Closure(string):void $service reloads or restarts the stock syslogd: receives `reload` or `restart` (tests inject one) */
	public function __construct(private LogCatalog $catalog = new LogCatalog(), private string $syslogFile = self::SYSLOG_FILE,
		private string $newsyslogFile = self::NEWSYSLOG_FILE, private ?Closure $service = null) {}

	/** The syslogd include. With local logging off it keeps only the header, so no file of these logs is written. */
	public function renderSyslog(DOMDocument $doc): string {
		$policy = LogPolicy::draft($doc);
		$level = $policy['default_log_level'] === 'default' ? '*' : $policy['default_log_level'];
		$text = "# Generated from the System log settings, do not edit.\n" . self::FORMAT_MARK . $policy['format'] . "\n";
		if ($policy['disablelocallogging']) return $text . "# Local logging is off.\n";
		foreach ($this->catalog->all() as $log) {
			if (!isset(self::PROGRAMS[$log->id]) || ($log->id === 'gui' && !$policy['lognginx'])) continue;
			$text .= '!' . implode(',', self::PROGRAMS[$log->id]) . "\n*.$level\t\t" . $log->file . "\n";
		}
		return $text . "!*\n";
	}

	/** The newsyslog entries: the general size, retention and compression unless the log has its own. */
	public function renderRotation(DOMDocument $doc): string {
		$general = FilterLogRotation::draft($doc);
		$flag = LogCompression::from($general['logcompressiontype'])->flag();
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		$text = "# Generated from the System log settings, do not edit.\n# logfilename\t[owner:group]\tmode count size when flags\n";
		foreach ($this->catalog->all() as $log) {
			if (!$log->rotates) continue;
			$section = XmlFields::child($syslog, $log->settings);
			$own = static function (string $name) use ($section): ?int {
				$value = $section === null ? null : XmlFields::optionalText($section, $name);
				return $value !== null && ctype_digit($value) ? (int)$value : null;
			};
			$size = $own('logfilesize') ?? $general['logfilesize'];
			$count = $own('rotatecount') ?? $general['rotatecount'];
			$text .= $log->file . "\troot:wheel\t600 $count " . max(1, intdiv($size, 1024)) . " * {$flag}C\n";
		}
		return $text;
	}

	/** Write both files when they changed and tell syslogd. Returns whether anything changed. */
	public function apply(DOMDocument $doc): bool {
		// Record the required signal before replacing either include. A retry must reach the daemon
		// even if the previous attempt wrote both files and then failed to signal it.
		$pending = $this->syslogFile . '.pending';
		$verb = $this->readOptional($pending);
		$desired = $this->renderSyslog($doc);
		$change = self::signal($this->readOptional($this->syslogFile), $desired);
		if ($change !== null && $verb !== 'restart') {
			$verb = $change;
			PrivateFile::replace($pending, $verb);
		}
		$this->write($doc);
		if ($verb === null) return false;
		if (!in_array($verb, ['reload', 'restart'], true)) throw new RuntimeException('The system log service could not apply the log settings.');
		($this->service ?? self::reloadStock(...))($verb);
		if (!unlink($pending)) throw new RuntimeException('The system log service could not apply the log settings.');
		return true;
	}

	/**
	 * Write both files when they changed, without telling syslogd (boot writes them before it starts).
	 * @return ?string null when nothing changed, else the verb syslogd needs: `reload`, or `restart` after a format change
	 */
	public function write(DOMDocument $doc): ?string {
		$syslog = $this->renderSyslog($doc);
		$rotation = $this->renderRotation($doc);
		$before = $this->readOptional($this->syslogFile);
		if ($before !== $syslog) {
			PrivateFile::replace($this->syslogFile, $syslog);
		}
		if ($this->readOptional($this->newsyslogFile) !== $rotation) {
			PrivateFile::replace($this->newsyslogFile, $rotation);
		}
		return self::signal($before, $syslog);
	}

	private static function signal(?string $before, string $syslog): ?string {
		if ($before === $syslog) return null;
		$restart = $before === null ? self::format($syslog) !== 'rfc3164' : self::format($before) !== self::format($syslog);
		return $restart ? 'restart' : 'reload';
	}

	/** The syslogd arguments the generated include asks for (the message format is a command line option), read without the configuration lock. */
	public function rcFlags(): array {
		$include = $this->readOptional($this->syslogFile);
		return $include !== null && self::format($include) === 'rfc5424' ? ['-O', 'rfc5424'] : [];
	}

	/** The format the include was generated for. */
	public static function format(string $include): string {
		return preg_match('/^' . self::FORMAT_MARK . '(rfc3164|rfc5424)$/m', $include, $m) === 1 ? $m[1] : 'rfc3164';
	}

	private function readOptional(string $path): ?string {
		clearstatcache(true, $path);
		if (!file_exists($path) && !is_link($path)) return null;
		return PrivateFile::read($path, 65536);
	}

	private static function reloadStock(string $verb): void {
		$result = \FreeSense\System\CommandOutput::read(['/usr/bin/timeout', '-f', '-k', '2', '18', '/etc/rc.d/syslogd', $verb], 16384);
		if ($result->exitCode !== 0) throw new RuntimeException('The system log service could not apply the log settings.');
	}
}
