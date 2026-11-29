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
 * Kea high availability of DHCPv4 and DHCPv6 as the pinned services_kea4/6_configure() and the two Settings pages: the
 * `libdhcp_ha.so` hook in hot-standby mode between this node and one peer, stored in /freesense/kea/ha and /freesense/kea6/ha
 * with the 1.2 names (enable, role, localname, localip, localport, remotename, remoteip, remoteport, heartbeatdelay,
 * maxresponsedelay, maxackdelay, maxunackedclients, maxrejectedleaseupdates, tls, scertref, mutualtls, ccertref). TLS material
 * is written beside the Kea state, never into the page.
 */
final readonly class KeaHighAvailability {
	public const array ROLES = ['primary', 'standby'];
	/** Pinned kea_defaults(); the DHCPv6 peer port is the DHCPv4 listen port (`PORT_V4`) plus one. */
	public const int PORT_V4 = 8765;
	public const array DEFAULTS = ['localport' => 8766, 'remoteport' => 8766, 'heartbeatdelay' => 10000, 'maxresponsedelay' => 60000,
		'maxackdelay' => 60000, 'maxunackedclients' => 0, 'maxrejectedleaseupdates' => 10];
	public const array TEXT = ['role', 'localname', 'localip', 'localport', 'remotename', 'remoteip', 'remoteport', 'heartbeatdelay',
		'maxresponsedelay', 'maxackdelay', 'maxunackedclients', 'maxrejectedleaseupdates', 'scertref', 'ccertref'];
	public const array FLAGS = ['enable', 'tls', 'mutualtls'];

	private static function record(DOMDocument $doc, string $section): ?DOMElement {
		$node = (new DOMXPath($doc))->query("/freesense/$section/ha")->item(0);
		return $node instanceof DOMElement ? $node : null;
	}

	/** @return array<string,string|bool> form values under their 1.2 names (empty text: the pinned default) */
	public static function read(DOMDocument $doc, string $section = 'kea6'): array {
		$record = self::record($doc, $section);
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

	public static function write(DOMDocument $doc, array $clean, string $section = 'kea6'): void {
		$parent = (new DOMXPath($doc))->query("/freesense/$section")->item(0) ?? $doc->documentElement->appendChild($doc->createElement($section));
		$record = self::record($doc, $section) ?? $parent->appendChild($doc->createElement('ha'));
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
	public static function certificate(DOMDocument $doc, string $refid, string $field): array {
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
	public static function hook(DOMDocument $doc, string $directory, string $section = 'kea6'): array {
		$values = self::read($doc, $section);
		if (!$values['enable']) {
			return [null, []];
		}
		$clean = self::validate($doc, $values);
		$prefix = $section === 'kea6' ? 'ha6' : 'ha4';
		$defaults = $section === 'kea6' ? self::DEFAULTS : ['localport' => self::PORT_V4, 'remoteport' => self::PORT_V4] + self::DEFAULTS;
		$number = static fn(string $name): int => $clean[$name] === '' ? $defaults[$name] : (int)$clean[$name];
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
			$files = ["{$prefix}_ca.pem" => $server['ca'] !== '' ? $server['ca'] : $server['crt'], "{$prefix}_scert.crt" => $server['crt'], "{$prefix}_scert.key" => $server['prv']];
			$ha += ['trust-anchor' => "$directory/{$prefix}_ca.pem", 'cert-file' => "$directory/{$prefix}_scert.crt", 'key-file' => "$directory/{$prefix}_scert.key",
				'require-client-certs' => false];
			if ($clean['mutualtls']) {
				$client = self::certificate($doc, $clean['ccertref'], 'ccertref');
				$files += ["{$prefix}_ccert.crt" => $client['crt'], "{$prefix}_ccert.key" => $client['prv']];
				$remote += ['cert-file' => "$directory/{$prefix}_ccert.crt", 'key-file' => "$directory/{$prefix}_ccert.key"];
				$ha['require-client-certs'] = true;
			}
		}
		$ha += ['peers' => [$local, $remote], 'heartbeat-delay' => $number('heartbeatdelay'), 'max-response-delay' => $number('maxresponsedelay'),
			'max-ack-delay' => $number('maxackdelay'), 'max-unacked-clients' => $number('maxunackedclients'),
			'max-rejected-lease-updates' => $number('maxrejectedleaseupdates')];
		return [['library' => 'libdhcp_ha.so', 'parameters' => ['high-availability' => [$ha]]], $files];
	}
}
