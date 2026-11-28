<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ntp;

use DomainException;
use DOMDocument;
use DOMElement;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\TimeServers;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * The one writer of the `ntpd` section for the four Services > NTP tabs. Each save checks the edit revision, validates every
 * value as the pinned ntpd_save_settings()/ntpd_save_acls() and the GPS and PPS pages do, and writes the 1.2 element names
 * and value forms, so a 1.2 configuration round-trips. Elements of `ntpd` that a tab does not own stay untouched.
 */
final class NtpSettingsEditor {
	public const int MAX_LEAP_BYTES = 65536;
	public const int MAX_INITCMD_BYTES = 4096;

	public static function revision(DOMDocument $document): string {
		$part = static function (string $name) use ($document): string {
			foreach ($document->documentElement?->childNodes ?? [] as $node) {
				if ($node instanceof DOMElement && $node->tagName === $name) return (string)$node->C14N();
			}
			return '';
		};
		$system = ConfigSection::find($document, 'system');
		return hash('sha256', $part('ntpd') . "\0" . ($system->exists() ? (string)$system->text('timeservers') : ''));
	}

	private static function check(DOMDocument $document, string $revision): void {
		if (!hash_equals(self::revision($document), $revision)) throw new DomainException('The NTP settings changed. Refresh before saving.');
	}

	private static function section(DOMDocument $document): ConfigSection {
		if ($document->documentElement === null) throw new DomainException('The configuration is empty.');
		return ConfigSection::create($document, 'ntpd');
	}

	/**
	 * Settings tab. `interface` holds roles from `$interfaceChoices`; `servers` the time server rows.
	 * @param array<string,mixed> $f
	 * @param array<string,string> $interfaceChoices role => label
	 */
	public static function saveSettings(DOMDocument $document, string $revision, array $f, array $interfaceChoices): void {
		self::check($document, $revision);
		foreach ($f['interface'] as $role) {
			if (!array_key_exists($role, $interfaceChoices)) throw new InvalidField('interface', "$role is not an interface NTP can listen on.");
		}
		if (count($f['servers']) > NtpSettings::MAX_SERVERS) throw new InvalidField('servers', 'Enter at most ' . NtpSettings::MAX_SERVERS . ' time servers.');
		$rows = [];
		foreach ($f['servers'] as $index => $row) {
			$host = strtolower(trim((string)$row['server']));
			if ($host === '') continue;
			$n = $index + 1;
			if (!TextFormat::NetworkHost->accepts($host)) {
				throw new InvalidField('servers', "Time server $n: NTP Time Server names must be valid domain names, IPv4 addresses, or IPv6 addresses.");
			}
			if (isset($rows[$host])) throw new InvalidField('servers', "Time server $n repeats an earlier entry.");
			$pool = $row['type'] === 'pool' || NtpSettings::isAutoPool($host);
			if ($row['noselect'] && $pool) throw new InvalidField('servers', "Time server $n: It is not possible to use 'No Select' for pools.");
			if ($row['auth'] && $pool) throw new InvalidField('servers', "Time server $n: It is not possible to use 'Authenticated' for pools.");
			if ($row['auth'] && !$f['serverauth']) {
				throw new InvalidField('servers', "Time server $n: The NTP authentication key information must be set to use 'Authenticated' for a server or peer.");
			}
			$rows[$host] = $row + ['host' => $host];
		}
		$range = static function (string $field, string $value, int $min, int $max, string $message): string {
			$value = trim($value);
			if ($value === '') return '';
			if (preg_match('/\A[0-9]{1,5}\z/', $value) !== 1 || (int)$value < $min || (int)$value > $max) throw new InvalidField($field, $message);
			return (string)(int)$value;
		};
		$peers = $range('ntpmaxpeers', (string)$f['ntpmaxpeers'], 4, 25, 'Max candidate pool peers must be a number between 4 and 25.');
		$orphan = $range('ntporphan', (string)$f['ntporphan'], 1, 15, 'The supplied value for NTP Orphan Mode is invalid.');
		self::pollOrder('ntpminpoll', $f['ntpminpoll'], $f['ntpmaxpoll'], 'NTP Maximum Poll Interval');
		if (strlen($f['leaptext']) > self::MAX_LEAP_BYTES) throw new InvalidField('leaptext', 'The leap second information is too large.');
		if ($f['leaptext'] !== '' && (preg_match('//u', $f['leaptext']) !== 1 || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $f['leaptext']) === 1)) {
			throw new InvalidField('leaptext', 'Enter the leap second list as plain text.');
		}
		$current = NtpSettings::fromDocument($document)->general;
		$key = $f['serverauthkey'] === '' && $current['serverauth'] ? $current['serverauthkey'] : trim((string)$f['serverauthkey']);
		if ($f['serverauth']) {
			$algo = $f['serverauthalgo'];
			$id = (int)$f['serverauthkeyid'];
			if ($key === '') throw new InvalidField('serverauthkey', "The supplied value for NTP Authentication key can't be empty.");
			if ($id < 1 || $id > 65535) throw new InvalidField('serverauthkeyid', 'The authentication Key ID must be between 1-65535.');
			if ($algo === 'md5' && (strlen($key) > 20 || !ctype_print($key))) {
				throw new InvalidField('serverauthkey', 'The supplied value for NTP Authentication key for MD5 digest must be from 1 to 20 printable characters.');
			}
			if ($algo === 'sha1' && (strlen($key) !== 40 || !ctype_xdigit($key))) {
				throw new InvalidField('serverauthkey', 'The supplied value for NTP Authentication key for SHA1 digest must be hex-encoded string of 40 characters.');
			}
			if ($algo === 'sha256' && (strlen($key) !== 64 || !ctype_xdigit($key))) {
				throw new InvalidField('serverauthkey', 'The supplied value for NTP Authentication key for SHA256 digest must be hex-encoded string of 64 characters.');
			}
			if (preg_match('/\s/', $key) === 1) throw new InvalidField('serverauthkey', 'The authentication key cannot contain spaces.');
		}

		$s = self::section($document);
		$s->set('enable', $f['enable'] ? 'enabled' : 'disabled');
		$f['interface'] === [] ? $s->remove('interface') : $s->set('interface', implode(',', $f['interface']));
		$lists = ['prefer' => [], 'noselect' => [], 'isauth' => [], 'ispool' => [], 'ispeer' => []];
		foreach ($rows as $host => $row) {
			if ($row['prefer']) $lists['prefer'][] = $host;
			if ($row['noselect']) $lists['noselect'][] = $host;
			if ($row['auth']) $lists['isauth'][] = $host;
			if ($row['type'] === 'pool') $lists['ispool'][] = $host;
			elseif ($row['type'] === 'peer') $lists['ispeer'][] = $host;
		}
		foreach ($lists as $name => $hosts) $hosts === [] ? $s->remove($name) : $s->set($name, implode(' ', $hosts) . ' ');
		$servers = $rows === [] ? TimeServers::validated([TimeServers::DEFAULT]) : TimeServers::validated(array_keys($rows));
		ConfigSection::create($document, 'system')->set('timeservers', $servers->stored());
		$s->setOrRemove('ntpmaxpeers', $peers);
		$s->set('orphan', $orphan);
		$s->set('ntpminpoll', $f['ntpminpoll']);
		$s->set('ntpmaxpoll', $f['ntpmaxpoll']);
		$s->set('dnsresolv', $f['dnsresolv']);
		foreach (['logpeer', 'logsys', 'clockstats', 'loopstats', 'peerstats', 'statsgraph'] as $flag) {
			$f[$flag] ? $s->set($flag, 'yes') : $s->remove($flag);
		}
		$s->setOrRemove('leapsec', $f['leaptext'] === '' ? '' : base64_encode($f['leaptext']));
		if ($f['serverauth']) {
			$s->set('serverauth', 'yes');
			$s->set('serverauthkey', base64_encode($key));
			$s->set('serverauthkeyid', (string)(int)$f['serverauthkeyid']);
			$s->set('serverauthalgo', $f['serverauthalgo']);
		} else {
			foreach (['serverauth', 'serverauthkey', 'serverauthkeyid', 'serverauthalgo'] as $name) $s->remove($name);
		}
	}

	/** @param array<string,mixed> $f the six default flags (true = restriction applied) and `rows` */
	public static function saveAcls(DOMDocument $document, string $revision, array $f): void {
		self::check($document, $revision);
		if (count($f['rows']) > NtpSettings::MAX_ACLS) throw new InvalidField('rows', 'Enter at most ' . NtpSettings::MAX_ACLS . ' networks.');
		$rows = [];
		foreach ($f['rows'] as $index => $row) {
			$network = trim((string)$row['acl_network']);
			$mask = trim((string)$row['mask']);
			$flags = array_filter(NtpSettings::ACL_FLAGS, static fn(string $name): bool => $row[$name] === true);
			if ($network === '' && $mask === '' && $flags === []) continue;
			$n = $index + 1;
			if (@inet_pton($network) === false || !TextFormat::Ip->accepts($network)) {
				throw new InvalidField('rows', "A valid IP address must be entered for row $n under Networks.");
			}
			if (NtpConfig::mask($network, $mask) === null) {
				throw new InvalidField('rows', str_contains($network, ':') ? "A valid IPv6 netmask must be entered for IPv6 row $n under Networks."
					: "A valid IPv4 netmask must be entered for IPv4 row $n under Networks.");
			}
			$rows[] = ['acl_network' => $network, 'mask' => (string)(int)$mask, 'flags' => $flags];
		}
		$s = self::section($document);
		foreach (NtpSettings::ACL_FLAGS as $name) {
			$inverted = in_array($name, NtpSettings::INVERTED_DEFAULTS, true);
			$store = $inverted ? !$f[$name] : $f[$name];
			$store ? $s->set($name, $inverted ? 'on' : 'yes') : $s->remove($name);
		}
		$ntpd = self::ntpd($document);
		foreach (iterator_to_array($ntpd->childNodes) as $node) {
			if ($node instanceof DOMElement && $node->tagName === 'restrictions') $ntpd->removeChild($node);
		}
		$restrictions = $ntpd->appendChild($document->createElement('restrictions'));
		foreach ($rows as $row) {
			$element = $restrictions->appendChild($document->createElement('row'));
			$element->appendChild($document->createElement('acl_network', $row['acl_network']));
			$element->appendChild($document->createElement('mask', $row['mask']));
			foreach ($row['flags'] as $name) $element->appendChild($document->createElement($name, 'yes'));
		}
	}

	/**
	 * Serial GPS tab. `$ports` are the serial callout devices present on the appliance.
	 * @param array<string,mixed> $f
	 * @param list<string> $ports
	 */
	public static function saveGps(DOMDocument $document, string $revision, array $f, array $ports): void {
		self::check($document, $revision);
		if ($f['gpsport'] !== '' && !in_array($f['gpsport'], $ports, true)) throw new InvalidField('gpsport', 'Select a listed serial port.');
		foreach (['gpsfudge1' => 'Fudge Time 1', 'gpsfudge2' => 'Fudge Time 2'] as $name => $label) {
			if (trim($f[$name]) !== '' && NtpSettings::decimal(trim($f[$name])) === '') throw new InvalidField($name, "$label must be a decimal number.");
		}
		if (trim($f['gpsstratum']) !== '' && (preg_match('/\A[0-9]{1,2}\z/', trim($f['gpsstratum'])) !== 1 || (int)$f['gpsstratum'] > 16)) {
			throw new InvalidField('gpsstratum', 'Stratum must be a whole number from 0 to 16.');
		}
		self::pollOrder('gpsminpoll', $f['gpsminpoll'], $f['gpsmaxpoll'], 'Maximum Poll Interval');
		if (trim($f['gpsrefid']) !== '' && NtpSettings::refid(trim($f['gpsrefid'])) === '') {
			throw new InvalidField('gpsrefid', 'The Clock ID must be 1 to 4 letters, digits or dots.');
		}
		$init = (string)$f['gpsinitcmd'];
		if (strlen($init) > self::MAX_INITCMD_BYTES || preg_match('/\A[\x20-\x7e\r\n\t]*\z/', $init) !== 1) {
			throw new InvalidField('gpsinitcmd', 'Enter at most ' . self::MAX_INITCMD_BYTES . ' bytes of printable ASCII commands.');
		}
		$ntpd = self::ntpd($document);
		$gps = self::replaceChild($document, $ntpd, 'gps');
		$set = static function (string $name, string $value) use ($document, $gps): void {
			if ($value !== '') $gps->appendChild($document->createElement($name))->textContent = $value;
		};
		// As in 1.2: no port removes the whole gps block except the type (the page then shows its defaults).
		$set('type', $f['gpstype']);
		if ($f['gpsport'] === '') return;
		$set('port', $f['gpsport']);
		$set('speed', $f['gpsspeed'] === '0' ? '' : $f['gpsspeed']);
		$set('autobaudinit', $f['autobaudinit'] ? 'yes' : '');
		$nmea = in_array('0', $f['gpsnmea'], true) ? 0 : array_sum(array_map('intval', $f['gpsnmea']));
		$gps->appendChild($document->createElement('nmea', (string)$nmea));
		$set('processpgrmf', $f['processpgrmf'] ? 'yes' : '');
		$set('fudge1', trim($f['gpsfudge1']));
		$set('fudge2', trim($f['gpsfudge2']));
		$set('stratum', trim($f['gpsstratum']));
		$set('prefer', $f['gpsprefer'] ? '' : 'on');
		foreach (['gpsnoselect' => 'noselect', 'gpsflag1' => 'flag1', 'gpsflag2' => 'flag2', 'gpsflag3' => 'flag3', 'gpsflag4' => 'flag4',
			'gpssubsec' => 'subsec', 'extstatus' => 'extstatus', 'autocorrect_initcmd' => 'autocorrect_initcmd'] as $field => $name) {
			$set($name, $f[$field] ? 'yes' : '');
		}
		$set('refid', trim($f['gpsrefid']));
		if (trim($init) !== '') {
			if ($f['autocorrect_initcmd']) $init = NmeaCommands::autocorrect($init);
			$set('initcmd', base64_encode($init));
			$sentences = NmeaCommands::sentences($init);
			if ($sentences !== []) {
				$element = $gps->appendChild($document->createElement('nmeaset'));
				foreach ($sentences as $sentence) $element->appendChild($document->createElement($sentence, '1'));
			}
		}
		$gps->appendChild($document->createElement('gpsminpoll', $f['gpsminpoll']));
		$gps->appendChild($document->createElement('gpsmaxpoll', $f['gpsmaxpoll']));
	}

	/** @param array<string,mixed> $f @param list<string> $ports */
	public static function savePps(DOMDocument $document, string $revision, array $f, array $ports): void {
		self::check($document, $revision);
		if ($f['ppsport'] !== '' && !in_array($f['ppsport'], $ports, true)) throw new InvalidField('ppsport', 'Select a listed serial port.');
		if (trim($f['ppsfudge1']) !== '' && NtpSettings::decimal(trim($f['ppsfudge1'])) === '') throw new InvalidField('ppsfudge1', 'Fudge Time must be a decimal number.');
		if (trim($f['ppsstratum']) !== '' && (preg_match('/\A[0-9]{1,2}\z/', trim($f['ppsstratum'])) !== 1 || (int)$f['ppsstratum'] > 16)) {
			throw new InvalidField('ppsstratum', 'Stratum must be a whole number from 0 to 16.');
		}
		self::pollOrder('ppsminpoll', $f['ppsminpoll'], $f['ppsmaxpoll'], 'Maximum Poll Interval');
		if (trim($f['ppsrefid']) !== '' && NtpSettings::refid(trim($f['ppsrefid'])) === '') {
			throw new InvalidField('ppsrefid', 'The Clock ID must be 1 to 4 letters, digits or dots.');
		}
		$ntpd = self::ntpd($document);
		if ($f['ppsport'] === '') {
			$old = self::child($ntpd, 'pps');
			if ($old !== null) $ntpd->removeChild($old);
			return;
		}
		$pps = self::replaceChild($document, $ntpd, 'pps');
		$set = static function (string $name, string $value) use ($document, $pps): void {
			if ($value !== '') $pps->appendChild($document->createElement($name))->textContent = $value;
		};
		$set('port', $f['ppsport']);
		$set('fudge1', trim($f['ppsfudge1']));
		$set('stratum', trim($f['ppsstratum']));
		foreach (['ppsflag2' => 'flag2', 'ppsflag3' => 'flag3', 'ppsflag4' => 'flag4'] as $field => $name) $set($name, $f[$field] ? 'yes' : '');
		$set('refid', trim($f['ppsrefid']));
		$pps->appendChild($document->createElement('ppsminpoll', $f['ppsminpoll']));
		$pps->appendChild($document->createElement('ppsmaxpoll', $f['ppsmaxpoll']));
	}

	private static function pollOrder(string $field, string $min, string $max, string $maxLabel): void {
		if (ctype_digit($min) && ctype_digit($max) && (int)$max < (int)$min) {
			throw new InvalidField($field, "The supplied value for Minimum Poll Interval is higher than $maxLabel.");
		}
	}

	private static function ntpd(DOMDocument $document): DOMElement {
		self::section($document)->set('enable', NtpSettings::fromDocument($document)->enabled ? 'enabled' : 'disabled');
		$node = self::child($document->documentElement, 'ntpd');
		if ($node === null) throw new DomainException('The NTP section could not be created.');
		return $node;
	}

	private static function child(DOMElement $parent, string $name): ?DOMElement {
		foreach ($parent->childNodes as $node) if ($node instanceof DOMElement && $node->tagName === $name) return $node;
		return null;
	}

	/** An empty replacement for a child block, in the same position. */
	private static function replaceChild(DOMDocument $document, DOMElement $parent, string $name): DOMElement {
		$fresh = $document->createElement($name);
		$old = self::child($parent, $name);
		$old === null ? $parent->appendChild($fresh) : $parent->replaceChild($fresh, $old);
		return $fresh;
	}
}
