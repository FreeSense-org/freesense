<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkImport(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function refuses(callable $call, string $message): void {
	try {
		$call();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

// The real Development 1.2 factory configuration.
$factory = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
checkImport(is_string($factory) && $factory !== '', 'The 1.2 fixture is missing.');
$result = ConfigurationImporter12::import($factory);
$doc = ConfigurationDocument::parse($result['xml']);
$xp = new DOMXPath($doc);
checkImport($doc->documentElement->getAttribute('format') === '2.0', 'The imported document is 2.0.');
checkImport($result['report']['version'] === '24.5', 'The 1.2 config version is reported.');
checkImport($result['report']['replaced'] === ['version', 'lastchange'], 'Bookkeeping is replaced, not copied.');
checkImport($result['report']['unsupported'] === [], 'The factory configuration has nothing unsupported.');
checkImport($xp->evaluate('string(/freesense/system/hostname)') === 'FreeSense', 'The host name survives.');
checkImport($xp->evaluate('string(/freesense/interfaces/lan/ipaddr)') === '192.168.1.1', 'The LAN address survives.');
checkImport($xp->evaluate('string(/freesense/system/user[name="admin"]/bcrypt-hash)') !== '', 'The administrator hash survives.');
checkImport($xp->evaluate('count(/freesense/filter/rule)') === 1.0, 'The firewall rule survives.');
checkImport($xp->evaluate('count(/freesense/version)') === 0.0, 'The 1.2 version element is gone.');

// A configuration with features 2.0 does not carry over reports each one and still imports the rest.
$rich = '<?xml version="1.0"?><freesense><version>24.6</version><lastchange>1</lastchange>'
	. '<system><hostname>edge</hostname><domain>lab.test</domain></system>'
	. '<interfaces><wan><if>em0</if><ipaddr>dhcp</ipaddr></wan></interfaces>'
	. '<aliases><alias><name>hosts</name><type>host</type><address>192.0.2.1</address></alias></aliases>'
	. '<openvpn><openvpn-server><vpnid>1</vpnid></openvpn-server></openvpn>'
	. '<ipsec><phase1><ikeid>1</ikeid></phase1></ipsec><vlans/><captiveportal/>'
	. '<ppps><ppp><if>l2tp0</if></ppp></ppps></freesense>';
$mixed = ConfigurationImporter12::import($rich);
checkImport(array_values(array_diff($mixed['report']['unsupported'], ['ipsec'])) === array_values(array_diff(['openvpn', 'ipsec', 'ppps'], ConfigurationImporter12::SUPPORTED)),
	'Unsupported sections are named and empty ones are skipped.');
checkImport(!in_array('ipsec', $mixed['report']['unsupported'], true) && str_contains($mixed['xml'], '<ipsec><phase1><ikeid>1</ikeid></phase1></ipsec>'),
	'The IPsec section is carried into the 2.0 document unchanged.');
checkImport(array_slice($mixed['report']['imported'], 0, 3) === ['system', 'interfaces', 'aliases'], 'Supported sections are imported in order.');
checkImport(str_contains($mixed['xml'], '<openvpn><openvpn-server><vpnid>1</vpnid></openvpn-server></openvpn>') && !str_contains($mixed['xml'], '<vlans'),
	'The OpenVPN section is carried over unchanged; unsupported sections are not.');
checkImport(str_contains(ConfigurationDocument::parse($mixed['xml'])->saveXML(), '<hostname>edge</hostname>'), 'The 2.0 document parses.');

// Refusals: not 1.2, already 2.0, wrong root, DOCTYPE, empty, nothing to import.
refuses(fn() => ConfigurationImporter12::import($mixed['xml']), 'A 2.0 document must not be imported again.');
refuses(fn() => ConfigurationImporter12::import('<opnsense><system/></opnsense>'), 'The root must be freesense or pfsense.');
refuses(fn() => ConfigurationImporter12::import('<!DOCTYPE x><freesense><system><a/></system></freesense>'), 'A DOCTYPE is refused.');
refuses(fn() => ConfigurationImporter12::import(''), 'An empty file is refused.');
refuses(fn() => ConfigurationImporter12::import('<freesense format="9.9"><system><a/></system></freesense>'), 'An unknown format is refused.');
// The unreleased 1.3 lab format is foreign now: neither the store nor the importer takes it, and no shim converts it.
$old = str_replace('format="2.0"', 'format="1.3"', $mixed['xml']);
refuses(fn() => ConfigurationDocument::parse($old), 'A 1.3 document is not loaded.');
refuses(fn() => ConfigurationImporter12::import($old), 'A 1.3 document is not imported.');
refuses(fn() => ConfigurationImporter12::import('<freesense><version>24.5</version><vlans><a/></vlans></freesense>'), 'A file with no readable section is refused.');
echo "Development 1.2 import: factory configuration, unsupported-section report, bookkeeping replacement and refusals passed.\n";
