<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Network\IpLiteral;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\Validation\InvalidField;

/**
 * DHCPv6 high availability as pinned services_kea6_configure() and services_dhcpv6_settings.php: the Kea `libdhcp_ha.so` hook in
 * hot-standby mode between this node and one peer, stored in /freesense/kea6/ha with the 1.2 names (enable, role, localname, localip,
 * localport, remotename, remoteip, remoteport, heartbeatdelay, maxresponsedelay, maxackdelay, maxunackedclients,
 * maxrejectedleaseupdates, tls, scertref, mutualtls, ccertref). TLS material is written beside the Kea state, never into the page.
 */
final readonly class Dhcp6HighAvailability {
	public const array ROLES = ['primary', 'standby'];
	/** Pinned kea_defaults(); the DHCPv6 peer port is the DHCPv4 listen port plus one. */
	public const array DEFAULTS = ['localport' => 8766, 'remoteport' => 8766, 'heartbeatdelay' => 10000, 'maxresponsedelay' => 60000,
		'maxackdelay' => 60000, 'maxunackedclients' => 0, 'maxrejectedleaseupdates' => 10];
	public const array TEXT = ['role', 'localname', 'localip', 'localport', 'remotename', 'remoteip', 'remoteport', 'heartbeatdelay',
		'maxresponsedelay', 'maxackdelay', 'maxunackedclients', 'maxrejectedleaseupdates', 'scertref', 'ccertref'];
	public const array FLAGS = ['enable', 'tls', 'mutualtls'];

	private static function record(DOMDocument $doc): ?DOMElement {
		$node = (new DOMXPath($doc))->query('/freesense/kea6/ha')->item(0);
		return $node instanceof DOMElement ? $node : null;
	}

	/** @return array<string,string|bool> form values under their 1.2 names (empty text: the pinned default) */
	public static function read(DOMDocument $doc): array {
		$record = self::record($doc);
		$values = [];
		foreach (self::FLAGS as $name) {
			$values[$name] = $record !== null && Dhcp6Fields::scalar($record, $name) !== null;
		}
		foreach (self::TEXT as $name) {
			$values[$name] = $record === null ? '' : (Dhcp6Fields::scalar($record, $name) ?? '');
		}
		return $values;
	}

	/** Pinned validation, by field. @return array<string,string|bool> */
	public static function validate(DOMDocument $doc, array $values): array {
		$clean = [];
		foreach (self::FLAGS as $name) {
			$clean[$name] = ($values[$name] ?? false) === true;
		}
		foreach (self::TEXT as $name) {
			$value = $values[$name] ?? '';
			if (!is_string($value) || strlen($value) > 128) {
				throw new InvalidField($name, 'Enter a valid value.');
			}
			$clean[$name] = trim($value);
		}
		if (!$clean['enable']) {
			return $clean;
		}
		if (!in_array($clean['role'] ?: 'primary', self::ROLES, true)) {
			throw new InvalidField('role', 'Choose the primary or standby role.');
		}
		foreach (['localname', 'remotename'] as $name) {
			if ($clean[$name] !== '' && !preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/', $clean[$name])) {
				throw new InvalidField($name, 'A name may use letters, digits, dots, dashes and underscores.');
			}
		}
		foreach (['localip' => 'local', 'remoteip' => 'remote'] as $name => $label) {
			$ip = IpLiteral::parse($clean[$name]);
			if ($ip === null || $ip->prefix !== null) {
				throw new InvalidField($name, "Enter the $label IP address of the high availability link.");
			}
		}
		if (inet_pton($clean['localip']) === inet_pton($clean['remoteip'])) {
			throw new InvalidField('remoteip', 'The remote address must differ from the local address.');
		}
		if (($clean['localname'] ?: self::hostname($doc)) === ($clean['remotename'] ?: self::hostname($doc))) {
			throw new InvalidField('remotename', 'The local and remote names must differ.');
		}
		foreach (['localport' => [1, 65535], 'remoteport' => [1, 65535], 'heartbeatdelay' => [0, 4294967295], 'maxresponsedelay' => [0, 4294967295],
			'maxackdelay' => [0, 4294967295], 'maxunackedclients' => [0, 4294967295], 'maxrejectedleaseupdates' => [0, 4294967295]] as $name => [$min, $max]) {
			if ($clean[$name] !== '' && (!preg_match('/\A[0-9]{1,10}\z/', $clean[$name]) || (int)$clean[$name] < $min || (int)$clean[$name] > $max)) {
				throw new InvalidField($name, "Enter a whole number from $min to $max.");
			}
		}
		if ($clean['tls']) {
			self::certificate($doc, $clean['scertref'], 'scertref');
			if ($clean['mutualtls']) {
				self::certificate($doc, $clean['ccertref'], 'ccertref');
			}
		}
		return $clean;
	}

	public static function write(DOMDocument $doc, array $clean): void {
		$kea6 = (new DOMXPath($doc))->query('/freesense/kea6')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('kea6'));
		$record = self::record($doc) ?? $kea6->appendChild($doc->createElement('ha'));
		$edit = new XmlEdit($record);
		foreach (self::FLAGS as $name) {
			$edit->flag($name, $clean[$name]);
		}
		foreach (self::TEXT as $name) {
			$edit->text($name, $clean[$name] === '' && $edit->children($name) === [] ? null : $clean[$name]);
		}
	}

	private static function hostname(DOMDocument $doc): string {
		return trim((new DOMXPath($doc))->evaluate('string(/freesense/system/hostname)')) ?: 'FreeSense';
	}

	/** @return array{crt:string,prv:string,ca:string} PEM texts of a certificate with its key and issuing chain */
	private static function certificate(DOMDocument $doc, string $refid, string $field): array {
		$cert = $refid === '' ? null : (new PkiSection($doc, 'cert'))->find($refid);
		$crt = is_array($cert) ? base64_decode((string)($cert['crt'] ?? ''), true) : false;
		$prv = is_array($cert) ? base64_decode((string)($cert['prv'] ?? ''), true) : false;
		if (!is_string($crt) || !is_string($prv) || !str_contains($crt, 'BEGIN CERTIFICATE') || !str_contains($prv, 'PRIVATE KEY')) {
			throw new InvalidField($field, 'Choose a certificate with its private key.');
		}
		$chain = '';
		$authorities = new PkiSection($doc, 'ca');
		for ($ref = (string)($cert['caref'] ?? ''), $depth = 0; $ref !== '' && $depth < 8; ++$depth) {
			$ca = $authorities->find($ref);
			$pem = is_array($ca) ? base64_decode((string)($ca['crt'] ?? ''), true) : false;
			if (!is_string($pem)) {
				break;
			}
			$chain .= rtrim($pem) . "\n";
			$ref = (string)($ca['caref'] ?? '');
		}
		return ['crt' => $crt, 'prv' => $prv, 'ca' => $chain];
	}

	/**
	 * The pinned hook and the TLS files it names.
	 * @return array{0:?array,1:array<string,string>} hook-library entry (null when disabled) and file name => contents
	 */
	public static function hook(DOMDocument $doc, string $directory): array {
		$values = self::read($doc);
		if (!$values['enable']) {
			return [null, []];
		}
		$clean = self::validate($doc, $values);
		$number = static fn(string $name): int => $clean[$name] === '' ? self::DEFAULTS[$name] : (int)$clean[$name];
		$tls = $clean['tls'];
		$scheme = $tls ? 'https://' : 'http://';
		$url = static fn(string $ip, int $port): string => $scheme . (str_contains($ip, ':') ? "[$ip]" : $ip) . ":$port/";
		$role = $clean['role'] ?: 'primary';
		$local = ['name' => $clean['localname'] ?: self::hostname($doc), 'role' => $role, 'url' => $url($clean['localip'], $number('localport')),
			'auto-failover' => true];
		$remote = ['name' => $clean['remotename'] ?: self::hostname($doc), 'role' => $role === 'primary' ? 'standby' : 'primary',
			'url' => $url($clean['remoteip'], $number('remoteport')), 'auto-failover' => true];
		$files = [];
		$ha = ['this-server-name' => $local['name'], 'restrict-commands' => true, 'mode' => 'hot-standby'];
		if ($tls) {
			$server = self::certificate($doc, $clean['scertref'], 'scertref');
			$files = ['ha6_ca.pem' => $server['ca'] !== '' ? $server['ca'] : $server['crt'], 'ha6_scert.crt' => $server['crt'], 'ha6_scert.key' => $server['prv']];
			$ha += ['trust-anchor' => "$directory/ha6_ca.pem", 'cert-file' => "$directory/ha6_scert.crt", 'key-file' => "$directory/ha6_scert.key",
				'require-client-certs' => false];
			if ($clean['mutualtls']) {
				$client = self::certificate($doc, $clean['ccertref'], 'ccertref');
				$files += ['ha6_ccert.crt' => $client['crt'], 'ha6_ccert.key' => $client['prv']];
				$remote += ['cert-file' => "$directory/ha6_ccert.crt", 'key-file' => "$directory/ha6_ccert.key"];
				$ha['require-client-certs'] = true;
			}
		}
		$ha += ['peers' => [$local, $remote], 'heartbeat-delay' => $number('heartbeatdelay'), 'max-response-delay' => $number('maxresponsedelay'),
			'max-ack-delay' => $number('maxackdelay'), 'max-unacked-clients' => $number('maxunackedclients'),
			'max-rejected-lease-updates' => $number('maxrejectedleaseupdates')];
		return [['library' => 'libdhcp_ha.so', 'parameters' => ['high-availability' => [$ha]]], $files];
	}
}
