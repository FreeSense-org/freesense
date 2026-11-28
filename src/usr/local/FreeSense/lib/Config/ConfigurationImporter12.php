<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Convert a Development 1.2 config.xml into a 2.0 document and say exactly what could not be carried over. */
namespace FreeSense\Config;

use DOMDocument;
use DOMElement;
use InvalidArgumentException;

final class ConfigurationImporter12
{
	/** Top-level sections the 2.0 code reads. They keep their 1.2 structure. */
	public const array SUPPORTED = [
		'system', 'interfaces', 'dhcpd', 'filter', 'nat', 'aliases', 'staticroutes', 'gateways', 'syslog', 'unbound',
		'restapi', 'rrd', 'revision', 'routing6', 'kea', 'interface_groups', 'installedpackages', 'lan_management', 'firewall', 'notifications', 'hasync',
		'dhcpdv6', 'kea6', 'dhcrelay', 'dhcrelay6',
		'ipsec',
		// D4 PPP: links, PPPoE servers, L2TP server, and cron (the PPPoE periodic reset items; other items are kept, not run).
		'ppps', 'pppoes', 'l2tp', 'cron',
		// Services > NTP (Settings, ACLs, Serial GPS, PPS), read by System\Ntp\NtpSettings.
		'ntpd',
		// D5 OpenVPN servers, clients and overrides, and the certificate manager records they (and IPsec) refer to.
		'openvpn', 'ca', 'cert', 'crl',
	];

	/** Bookkeeping that the 2.0 store writes itself. */
	public const array REPLACED = ['version', 'lastchange'];

	/**
	 * @return array{xml: string, report: array{imported: list<string>, replaced: list<string>, unsupported: list<string>, version: string}}
	 */
	public static function import(string $xml): array
	{
		$source = self::load($xml);
		$out = new DOMDocument('1.0', 'UTF-8');
		$out->formatOutput = false;
		$root = $out->appendChild($out->createElement('freesense'));
		$root->setAttribute('format', ConfigurationDocument::FORMAT);
		$report = ['imported' => [], 'replaced' => [], 'unsupported' => [], 'version' => ''];
		foreach ($source->documentElement->childNodes as $child) {
			if (!$child instanceof DOMElement) {
				continue;
			}
			$name = $child->tagName;
			if ($name === 'version') {
				$report['version'] = trim($child->textContent);
			}
			if (in_array($name, self::REPLACED, true)) {
				$report['replaced'][] = $name;
			} elseif (in_array($name, self::SUPPORTED, true)) {
				$imported = $root->appendChild($out->importNode($child, true));
				if ($name === 'system') {
					self::markIpv6Policy($imported);
				}
				$report['imported'][] = $name;
			} elseif ($child->childElementCount > 0 || trim($child->textContent) !== '') {
				// Never drop configured behavior silently: the report names every section that was left out.
				$report['unsupported'][] = $name;
			}
		}
		if ($report['imported'] === []) {
			throw new InvalidArgumentException('The file has no configuration sections that FreeSense 2.0 reads.');
		}
		$result = $out->saveXML();
		ConfigurationDocument::parse($result);
		return ['xml' => $result, 'report' => $report];
	}

	/**
	 * Pinned 1.2 blocks all IPv6 unless `system/ipv6allow` is present; 2.0 allows IPv6 unless the explicit off marker is
	 * recorded (NetworkingSettings::IPV6_OFF). Record the marker so the imported file keeps the pinned behaviour.
	 */
	private static function markIpv6Policy(DOMElement $system): void
	{
		foreach ($system->childNodes as $node) {
			if ($node instanceof DOMElement && in_array($node->tagName, ['ipv6allow', 'noipv6allow'], true)) {
				return;
			}
		}
		$system->appendChild($system->ownerDocument->createElement('noipv6allow'));
	}

	private static function load(string $xml): DOMDocument
	{
		if ($xml === '' || str_contains($xml, "\0") || !preg_match('//u', $xml) || str_contains($xml, '<!DOCTYPE')) {
			throw new InvalidArgumentException('Invalid configuration document.');
		}
		$previous = libxml_use_internal_errors(true);
		try {
			$doc = new DOMDocument();
			if (!$doc->loadXML($xml, LIBXML_NONET) || $doc->doctype !== null) {
				throw new InvalidArgumentException('Malformed configuration XML.');
			}
			$root = $doc->documentElement;
			if (!in_array($root?->tagName, ['freesense', 'pfsense'], true) || $root->namespaceURI !== null) {
				throw new InvalidArgumentException('A Development 1.2 FreeSense or a pfSense configuration is required.');
			}
			$format = $root->getAttribute('format');
			if ($format === ConfigurationDocument::FORMAT) {
				throw new InvalidArgumentException('This configuration is already in the 2.0 format.');
			}
			if ($format !== '' && $format !== '1.2') {
				throw new InvalidArgumentException('Unknown configuration format.');
			}
			if (($doc->encoding !== null && strcasecmp($doc->encoding, 'UTF-8') !== 0)) {
				throw new InvalidArgumentException('Configuration must be UTF-8.');
			}
			return $doc;
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
	}
}
