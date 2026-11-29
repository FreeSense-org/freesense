<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\PrivateFile;

/**
 * The dhclient.conf of one DHCP interface (1.2 interface_dhcp_configure). An interface with no client, alias or MTU
 * setting has none, and the stock client defaults apply.
 */
final readonly class Dhcp4ClientConfig {
	public const string DIRECTORY = '/var/etc/freesense';
	private const int MAX_OVERRIDE_BYTES = 65536;

	public function __construct(private string $directory = self::DIRECTORY) {}

	public static function standard(): self {
		return new self(getenv('FREESENSE_DHCLIENT_DIR') ?: self::DIRECTORY);
	}

	/**
	 * Write or remove the file of this role.
	 * @return array{arguments: list<string>, changed: bool} the extra dhclient arguments, and whether the file changed
	 */
	public function write(DOMDocument $doc, string $role, string $device, string $mac = ''): array {
		$text = self::render($doc, $role, $device, $mac);
		$file = $this->directory . '/dhclient_' . $role . '.conf';
		$old = is_file($file) ? (string)file_get_contents($file) : null;
		if ($text === null) {
			if ($old !== null) {
				unlink($file);
			}
			return ['arguments' => [], 'changed' => $old !== null];
		}
		if (!is_dir($this->directory) && !mkdir($this->directory, 0755, true) && !is_dir($this->directory)) {
			throw new \RuntimeException('Cannot create the DHCP client configuration directory.');
		}
		if ($old !== $text) {
			PrivateFile::replace($file, $text);
		}
		return ['arguments' => ['-c', $file], 'changed' => $old !== $text];
	}

	/** The file text, or null when the interface needs none. Saved values that break their rule are left out. */
	public static function render(DOMDocument $doc, string $role, string $device, string $mac = ''): ?string {
		$path = new DOMXPath($doc);
		$element = $path->query('/freesense/interfaces/' . $role)->item(0);
		if (!$element instanceof DOMElement || !InterfaceBinding::validDevice($device)) {
			return null;
		}
		$values = Dhcp4ClientSettings::read($element);
		foreach (array_keys(Dhcp4ClientSettings::TEXTS) as $name) {
			if (Dhcp4ClientSettings::error($name, $values[$name]) !== null) {
				$values[$name] = '';
			}
		}
		$vlanPriority = $values['dhcpvlanenable'] && $values['dhcpcvpt'] !== '';
		// A client that must not take the default route runs the System's wrapper of the stock script.
		$script = DhcpDefaultRoute::owns($doc, $role) ? '' : 'script "' . DhcpDefaultRoute::SECONDARY_SCRIPT . "\";\n";
		if ($path->query('./mtu', $element)->length === 0 && !$values['adv_dhcp_config_advanced'] && !$values['adv_dhcp_config_file_override']
			&& $values['dhcphostname'] === '' && $values['alias-address'] === '' && $values['dhcprejectfrom'] === '' && !$vlanPriority) {
			return $script === '' ? null : $script;
		}
		if ($values['adv_dhcp_config_file_override'] && ($override = self::override($values['adv_dhcp_config_file_override_path'])) !== null) {
			// Override files may not name a script of their own, so this one decides.
			return $script . self::substitute($override, $device, $values['dhcphostname'], $mac);
		}
		$advanced = $values['adv_dhcp_config_advanced'];
		// A server-sent MTU never replaces the interface's own.
		$lines = ['supersede interface-mtu 0;'];
		if ($advanced) {
			foreach (Dhcp4ClientSettings::TIMINGS as $name => $statement) {
				if ($values[$name] !== '') {
					$lines[] = $statement . ' ' . $values[$name] . ';';
				}
			}
		} else {
			array_push($lines, 'timeout 60;', 'retry 15;', 'select-timeout 0;', 'initial-interval 1;');
		}
		if ($vlanPriority) {
			$lines[] = 'vlan-pcp ' . Dhcp4ClientSettings::VLAN_PRIORITIES[$values['dhcpcvpt']] . ';';
		}
		if ($values['dhcphostname'] !== '') {
			if (!$advanced) {
				$lines[] = 'send dhcp-client-identifier "' . $values['dhcphostname'] . '";';
			}
			$lines[] = 'send host-name "' . $values['dhcphostname'] . '";';
		}
		if ($advanced) {
			foreach (Dhcp4ClientSettings::split($values['adv_dhcp_send_options']) as $option) {
				$lines[] = 'send ' . $option . ';';
			}
			foreach (['adv_dhcp_request_options' => 'request', 'adv_dhcp_required_options' => 'require'] as $name => $statement) {
				if ($values[$name] !== '') {
					$lines[] = $statement . ' ' . $values[$name] . ';';
				}
			}
			foreach (Dhcp4ClientSettings::split($values['adv_dhcp_option_modifiers']) as $modifier) {
				$lines[] = $modifier . ';';
			}
		}
		if ($values['dhcprejectfrom'] !== '') {
			$lines[] = 'reject ' . implode(', ', Dhcp4ClientSettings::addresses($values['dhcprejectfrom'])) . ';';
		}
		$text = self::substitute("interface \"$device\" {\n\t" . implode("\n\t", $lines) . "\n}\n", $device, $values['dhcphostname'], $mac);
		if ($values['alias-address'] !== '') {
			$bits = (int)($values['alias-subnet'] ?: 32);
			$text .= "alias {\n\tinterface \"$device\";\n\tfixed-address {$values['alias-address']};\n\toption subnet-mask "
				. long2ip((0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF) . ";\n}\n";
		}
		return $script . $text;
	}

	/**
	 * An override file must be a root-owned file that others cannot change, and must not name a script: that would run
	 * any program as root. An unusable file is logged and the page settings apply.
	 */
	private static function override(string $path): ?string {
		$file = $path === '' ? false : realpath($path);
		if ($file === false || !is_file($file) || filesize($file) > self::MAX_OVERRIDE_BYTES
			|| (PHP_OS_FAMILY !== 'Windows' && (fileowner($file) !== 0 || (fileperms($file) & 0022) !== 0))) {
			syslog(LOG_ERR, 'freesense: the DHCP client override file is missing or not a protected root file; the page settings are used.');
			return null;
		}
		$text = (string)file_get_contents($file);
		if (preg_match('/(?:\A|[;{}\s])(?:script|media)\s+"/i', (string)preg_replace('/^\s*#.*$/m', '', $text)) === 1) {
			syslog(LOG_ERR, 'freesense: the DHCP client override file names a script or media; the page settings are used.');
			return null;
		}
		return $text;
	}

	/** The pinned `{interface}`, `{hostname}` and `{mac_addr_(ascii|hex)(U|L)<delimiter>}` substitutions. */
	public static function substitute(string $text, string $device, string $hostname, string $mac): string {
		$text = str_replace(['{interface}', '{hostname}'], [$device, $hostname], $text);
		return (string)preg_replace_callback('/\{mac_addr_(ascii|hex)([UL])([ :.-]?)\}/i', static function (array $match) use ($mac): string {
			$address = str_replace(':', '', strtoupper($match[2]) === 'U' ? strtoupper($mac) : strtolower($mac));
			return implode($match[3], str_split(strtolower($match[1]) === 'hex' ? bin2hex($address) : $address, 2));
		}, $text);
	}
}
