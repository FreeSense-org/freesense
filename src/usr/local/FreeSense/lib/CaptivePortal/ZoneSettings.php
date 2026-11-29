<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use Throwable;

/** The Configuration tab of a zone: the 1.2 fields, defaults, checks and stored form. */
final class ZoneSettings {
	public const array AUTH_METHODS = ['authserver', 'none', 'radmac'];
	public const array CONCURRENT = ['multiple', 'disabled', 'last', 'first'];
	public const array MAC_FORMATS = ['default', 'singledash', 'ietf', 'cisco', 'unformatted'];
	public const array ACCOUNTING_UPDATES = ['none', 'stopstart', 'stopstartfreeradius', 'interimupdate'];
	public const string LOCAL_SERVER = 'Local Auth - Local Database';
	/** Whole numbers of at least one, or empty. */
	private const array NUMBERS = ['maxprocperip' => 1000000, 'timeout' => 5256000, 'idletimeout' => 5256000, 'trafficquota' => 1073741824,
		'freelogins_count' => 1000000, 'freelogins_resettimeout' => 876000, 'bwdefaultdn' => 100000000, 'bwdefaultup' => 100000000];
	private const array URLS = ['preauthurl' => 'Pre-authentication redirect URL', 'redirurl' => 'After authentication Redirection URL',
		'blockedmacsurl' => 'Blocked MAC address redirect URL'];
	private const array FLAGS = ['freelogins_updatetimeouts', 'localauth_priv', 'radacct_enable', 'reauthenticate', 'preservedb', 'radmac_fallback',
		'peruserbw', 'nohttpsforwards', 'logoutwin_enable', 'nomacfilter', 'radiussession_timeout', 'radiustraffic_quota', 'radiusperuserbw',
		'passthrumacadd', 'reverseacct', 'includeidletime', 'customhtml', 'customlogo', 'custombg'];
	private const array TEXTS = ['descr', 'maxprocperip', 'timeout', 'idletimeout', 'trafficquota', 'freelogins_count', 'freelogins_resettimeout',
		'auth_method', 'radacct_server', 'reauthenticateacct', 'httpsname', 'preauthurl', 'blockedmacsurl', 'certref', 'redirurl',
		'radmac_format', 'radiusnasid'];

	/** @return array<string,array{name:string,device:string}> assigned interfaces by role */
	public static function interfaces(DOMDocument $doc): array {
		$choices = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			$descr = trim((string)$binding->field('descr'));
			$choices[$role] = ['name' => $descr !== '' ? $descr : strtoupper($role), 'device' => $binding->device];
		}
		return $choices;
	}

	/** @return list<string> the "type - name" values a zone may select, as 1.2 lists them */
	public static function servers(DOMDocument $doc): array {
		$servers = [];
		foreach ((new DOMXPath($doc))->query('/freesense/system/authserver') as $server) {
			$type = XmlText::of($server, 'type');
			$name = XmlText::of($server, 'name');
			if (in_array($type, ['ldap', 'radius'], true) && $name !== '') $servers[] = "$type - $name";
		}
		return [...$servers, self::LOCAL_SERVER];
	}

	/** @return list<string> */
	public static function list(DOMElement $zone, string $name): array {
		return array_values(array_filter(explode(',', PortalConfig::text($zone, $name)), static fn(string $item): bool => $item !== ''));
	}

	/** The stored values as the page shows them; the RADIUS MAC secret only says whether it is set. */
	public static function read(DOMDocument $doc, string $name): array {
		$zone = PortalConfig::zone($doc, $name);
		$values = [];
		foreach (self::TEXTS as $field) $values[$field] = PortalConfig::text($zone, $field);
		foreach (self::FLAGS as $field) $values[$field] = PortalConfig::has($zone, $field);
		$values['enable'] = PortalConfig::has($zone, 'enable');
		$values['httpslogin'] = PortalConfig::has($zone, 'httpslogin');
		$values['interface'] = self::list($zone, 'interface');
		$values['auth_server'] = self::list($zone, 'auth_server');
		$values['auth_server2'] = self::list($zone, 'auth_server2');
		$concurrent = PortalConfig::child($zone, 'noconcurrentlogins');
		$values['noconcurrentlogins'] = $concurrent === null ? 'multiple' : ($concurrent->textContent === '' ? 'disabled' : $concurrent->textContent);
		$values['auth_method'] = $values['auth_method'] ?: 'authserver';
		$values['radmac_format'] = $values['radmac_format'] ?: 'default';
		$values['reauthenticateacct'] = $values['reauthenticateacct'] ?: 'none';
		$terms = base64_decode(PortalConfig::text($zone, 'termsconditions'), true);
		$values['termsconditions'] = $terms === false || preg_match('//u', $terms) !== 1 ? '' : $terms;
		$values['radmac_secret_set'] = PortalConfig::text($zone, 'radmac_secret') !== '';
		$values['maxproc'] = PortalConfig::text($zone, 'maxproc');
		return $values;
	}

	/**
	 * Validate every field against the document, then write the zone in the 1.2 form.
	 * @param array<string,mixed> $values
	 * @return list<string> warnings that do not stop the save
	 */
	public static function save(DOMDocument $doc, string $name, array $values): array {
		$zone = PortalConfig::zone($doc, $name);
		$values = self::normalized($values);
		$warnings = self::validate($doc, $name, $values);
		if (!ctype_digit(PortalConfig::text($zone, 'zoneid'))) PortalConfig::set($zone, 'zoneid', (string)PortalConfig::nextZoneId($doc));
		PortalConfig::set($zone, 'interface', implode(',', $values['interface']));
		PortalConfig::set($zone, 'descr', $values['descr']);
		// 1.2 writes maxproc from a field its form does not have; a stored value stays.
		if (!PortalConfig::has($zone, 'maxproc')) PortalConfig::set($zone, 'maxproc', '');
		PortalConfig::set($zone, 'maxprocperip', $values['maxprocperip'] === '' ? null : $values['maxprocperip']);
		foreach (['timeout', 'idletimeout', 'trafficquota', 'freelogins_count', 'freelogins_resettimeout'] as $field) {
			PortalConfig::set($zone, $field, $values[$field]);
		}
		PortalConfig::flag($zone, 'enable', $values['enable']);
		PortalConfig::set($zone, 'auth_method', $values['auth_method']);
		PortalConfig::set($zone, 'auth_server', $values['auth_method'] === 'none' ? '' : implode(',', $values['auth_server']));
		PortalConfig::set($zone, 'auth_server2', $values['auth_method'] === 'authserver' ? implode(',', $values['auth_server2']) : '');
		PortalConfig::set($zone, 'radacct_server', $values['radacct_server']);
		if (($values['radmac_secret'] ?? '') !== '') PortalConfig::set($zone, 'radmac_secret', $values['radmac_secret']);
		PortalConfig::set($zone, 'reauthenticateacct', $values['reauthenticateacct']);
		PortalConfig::flag($zone, 'httpslogin', $values['httpslogin']);
		foreach (['httpsname', 'preauthurl', 'blockedmacsurl', 'certref', 'redirurl'] as $field) PortalConfig::set($zone, $field, $values[$field]);
		foreach (['bwdefaultdn', 'bwdefaultup'] as $field) PortalConfig::set($zone, $field, $values['peruserbw'] ? $values[$field] : null);
		foreach (self::FLAGS as $field) PortalConfig::flag($zone, $field, $values[$field]);
		PortalConfig::set($zone, 'noconcurrentlogins', match ($values['noconcurrentlogins']) {
			'multiple' => null, 'disabled' => '', default => $values['noconcurrentlogins'],
		});
		PortalConfig::set($zone, 'radmac_format', $values['radmac_format']);
		PortalConfig::set($zone, 'radiusnasid', trim($values['radiusnasid']));
		PortalConfig::set($zone, 'termsconditions', base64_encode(strip_tags($values['termsconditions'])));
		return $warnings;
	}

	private static function normalized(array $values): array {
		foreach ([...self::TEXTS, ...array_keys(self::NUMBERS)] as $field) $values[$field] = (string)($values[$field] ?? '');
		foreach ([...self::FLAGS, 'enable', 'httpslogin'] as $field) $values[$field] = ($values[$field] ?? false) === true;
		foreach (['interface', 'auth_server', 'auth_server2'] as $field) $values[$field] = array_values(array_unique($values[$field] ?? []));
		$values['noconcurrentlogins'] = (string)($values['noconcurrentlogins'] ?? 'multiple');
		$values['termsconditions'] = (string)($values['termsconditions'] ?? '');
		$values['radmac_secret'] = (string)($values['radmac_secret'] ?? '');
		return $values;
	}

	/** @return list<string> */
	private static function validate(DOMDocument $doc, string $name, array $values): array {
		$zone = PortalConfig::zone($doc, $name);
		$interfaces = self::interfaces($doc);
		$servers = self::servers($doc);
		$enabled = $values['enable'];
		$refuse = static fn(string $field, string $message): never => throw new InvalidField($field, $message);
		foreach (['auth_method' => self::AUTH_METHODS, 'noconcurrentlogins' => self::CONCURRENT, 'radmac_format' => self::MAC_FORMATS,
			'reauthenticateacct' => self::ACCOUNTING_UPDATES] as $field => $choices) {
			if (!in_array($values[$field], $choices, true)) $refuse($field, 'Choose one of the offered values.');
		}
		foreach (self::NUMBERS as $field => $limit) {
			$value = $values[$field];
			if ($value !== '' && (preg_match('/\A[0-9]{1,10}\z/D', $value) !== 1 || (int)$value < ($field === 'freelogins_count' ? 0 : 1) || (int)$value > $limit)) {
				$refuse($field, match ($field) {
					'timeout' => 'The timeout must be at least 1 minute.',
					'idletimeout' => 'The idle timeout must be at least 1 minute.',
					'trafficquota' => 'The traffic quota must be at least 1 megabyte.',
					'freelogins_count' => 'The pass-through credit count must be a number or left blank.',
					'freelogins_resettimeout' => 'The waiting period to restore pass-through credits must be above 0 hours.',
					default => "Enter a whole number from 1 to $limit, or leave it empty.",
				});
			}
		}
		if ((int)$values['freelogins_count'] >= 1 && (int)$values['freelogins_resettimeout'] < 1) {
			$refuse('freelogins_resettimeout', 'The waiting period to restore pass-through credits must be above 0 hours.');
		}
		foreach (self::URLS as $field => $label) {
			if ($values[$field] !== '' && !self::url($values[$field])) $refuse($field, "$label contents must be a valid URL");
		}
		$nasid = trim($values['radiusnasid']);
		if ($nasid !== '' && preg_match('/\A[\x21-\x7e]{3,253}\z/D', $nasid) !== 1) {
			$refuse('radiusnasid', 'The NAS-Identifier must be 3-253 characters long and should only contain ASCII characters.');
		}
		foreach ($values['interface'] as $role) {
			if (!isset($interfaces[$role])) $refuse('interface', 'Choose assigned and enabled interfaces.');
		}
		foreach (['auth_server', 'auth_server2'] as $field) {
			if (array_diff($values[$field], $servers) !== []) $refuse($field, 'Choose configured authentication servers.');
		}
		if ($values['radacct_server'] !== '' && !in_array('radius - ' . $values['radacct_server'], $servers, true)) {
			$refuse('radacct_server', 'Choose a configured RADIUS accounting server.');
		}
		if ($values['radacct_enable'] && $values['radacct_server'] === '') $refuse('radacct_server', 'You need to select at least one accounting server.');
		if ($values['certref'] !== '' && !self::certificate($doc, $values['certref'])) $refuse('certref', 'Choose a certificate that has its private key.');
		if (!$enabled) return [];

		if ($values['interface'] === []) $refuse('interface', 'The field Interface is required.');
		$members = [];
		foreach ((new DOMXPath($doc))->query('/freesense/bridges/bridged/members') as $list) $members = [...$members, ...explode(',', $list->textContent)];
		foreach ($values['interface'] as $role) {
			if (in_array($role, $members, true)) {
				$refuse('interface', 'The captive portal cannot be used on interface ' . $interfaces[$role]['name'] . ' since it is part of a bridge.');
			}
			foreach (PortalConfig::zones($doc) as $other => $element) {
				if ($other !== $name && in_array($role, self::list($element, 'interface'), true)) {
					$refuse('interface', 'The captive portal cannot be used on interface ' . $interfaces[$role]['name'] . " since it is used already on $other instance.");
				}
			}
			try {
				InterfaceBinding::forRole($doc, $role)->configuredStaticIpv4();
			} catch (Throwable) {
				$refuse('interface', 'The captive portal needs a static IPv4 address on interface ' . $interfaces[$role]['name'] . '.');
			}
		}
		if ($values['httpslogin']) {
			if ($values['certref'] === '') $refuse('certref', 'Certificate must be specified for HTTPS login.');
			if (preg_match('/\A(?=.{1,253}\z)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?\z/D', $values['httpsname']) !== 1) {
				$refuse('httpsname', 'The HTTPS server name must be specified for HTTPS login.');
			}
		}
		if ($values['auth_method'] !== 'none' && $values['auth_server'] === []) $refuse('auth_server', 'You need to select at least one authentication server.');
		if ($values['auth_method'] === 'radmac') {
			if (array_any($values['auth_server'], static fn(string $server): bool => !str_starts_with($server, 'radius - '))) {
				$refuse('auth_server', 'RADIUS MAC Authentication can only be performed on a RADIUS server.');
			}
			if ($values['nomacfilter']) $refuse('nomacfilter', 'RADIUS MAC Authentication cannot be used if MAC filtering is disabled');
			if ($values['radmac_secret'] === '' && PortalConfig::text($zone, 'radmac_secret') === '') $refuse('radmac_secret', 'Enter the RADIUS MAC secret.');
		}
		$warnings = [];
		if ((int)$values['timeout'] > 0) {
			$path = new DOMXPath($doc);
			foreach ($values['interface'] as $role) {
				if ($path->query("/freesense/dhcpd/$role/enable")->length === 0) continue;
				$lease = (int)$path->evaluate("string(/freesense/dhcpd/$role/defaultleasetime)") ?: 7200;
				if ((int)$values['timeout'] * 60 > $lease) {
					$warnings[] = 'The hard timeout is longer than the default lease time of the DHCP server on ' . $interfaces[$role]['name'] . '.';
				}
			}
		}
		return $warnings;
	}

	/** An absolute http or https URL without whitespace or control characters, safe in a Location header. */
	public static function url(string $url): bool {
		return strlen($url) <= 2048 && preg_match('~\Ahttps?://[^\s\x00-\x1F\x7F<>"\'\\\\]+\z~iD', $url) === 1
			&& is_string(parse_url($url, PHP_URL_HOST));
	}

	private static function certificate(DOMDocument $doc, string $refid): bool {
		foreach ((new DOMXPath($doc))->query('/freesense/cert') as $cert) {
			if (XmlText::of($cert, 'refid') === $refid) return XmlText::of($cert, 'prv') !== '' && XmlText::of($cert, 'crt') !== '';
		}
		return false;
	}
}
