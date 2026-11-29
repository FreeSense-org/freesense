<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * A service save or apply (UPnP, IGMP proxy, Captive Portal, IPsec) loads the confirmed firewall with that service's own
 * rules only: rule, NAT and alias edits the operator has not applied stay drafts. A captive portal zone that cannot be
 * enforced is closed instead of left open.
 */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\ServiceActivation;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Http\CaptivePortal\PortalChange;
use FreeSense\Notifications\Notice;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';
require_once __DIR__ . '/CaptivePortalFixture.php';

function draftCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$dir = sys_get_temp_dir() . '/freesense-service-drafts-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	// The portal zone exists but is not enabled yet.
	$xml = (string)portalDocument()->saveXML();
	$xml = str_replace('<enable/><auth_method>', '<auth_method>', $xml);
	$xml = str_replace('</interfaces>', '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces>', $xml);
	$store->save($xml);
	$rules = new StoredPolicy($store);
	$rules->replace($rules->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.10', 'destination' => 'any']]);
	$kernel = new TestPacketFilter();
	$engine = static fn(): PolicyActivation => new PolicyActivation($store, new ActivationJournal($dir), $kernel);
	$journal = static fn(): array => (new ActivationJournal($dir))->read();
	$text = static fn(): string => $journal()['current']['candidate']->text;
	$allow = static function (DOMDocument $doc): void {};

	draftCheck(ServiceActivation::apply($store, $allow, [ServiceRules::UPNP], $engine()) !== null && $kernel->loads === 0,
		'Without a confirmed policy a service save loads nothing.');
	$engine()->apply($engine()->status()['configured_sha256']);
	$previous = $journal()['previous'];

	// The draft the operator has not applied: one more pass rule.
	$rules->replace($rules->read()['revision'], [...$rules->read()['rules'], ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.99', 'destination' => 'any']]);
	$drafted = static function (string $what) use ($text, $engine, $previous, $journal): void {
		draftCheck(!str_contains($text(), '192.0.2.99') && str_contains($text(), '192.0.2.10'), "$what loaded the unapplied rule:\n" . $text());
		$status = $engine()->status();
		draftCheck($status['active_sha256'] !== null && $status['active_sha256'] !== $status['configured_sha256'], "$what: the draft is no longer offered.");
		draftCheck($journal()['previous'] === $previous, "$what replaced the rollback target.");
	};
	$edit = static function (Closure $change) use ($store): void {
		$store->editDocument(static function (DOMDocument $doc) use ($change): array {
			$change($doc);
			return [];
		});
	};
	$append = static function (DOMDocument $doc, DOMElement $parent, string $xml): void {
		$fragment = $doc->createDocumentFragment();
		$fragment->appendXML($xml);
		$parent->appendChild($fragment);
	};
	$packages = static function (DOMDocument $doc) use ($append): void {
		$append($doc, $doc->documentElement, '<installedpackages><miniupnpd><config><enable>on</enable><enable_upnp>on</enable_upnp>'
			. '<ext_iface>wan</ext_iface><iface_array>lan</iface_array></config></miniupnpd></installedpackages>');
	};
	$edit($packages);
	$loads = $kernel->loads;
	draftCheck(ServiceActivation::apply($store, $allow, [ServiceRules::UPNP], $engine()) === null && $kernel->loads === $loads + 1
		&& str_contains($text(), 'rdr-anchor "miniupnpd"'), "UPnP loads its anchors:\n" . $text());
	$drafted('UPnP');
	draftCheck(ServiceActivation::apply($store, $allow, [ServiceRules::UPNP], $engine()) === null && $kernel->loads === $loads + 1, 'An unchanged service loads nothing.');
	// The journal is read back: the service generation survives a restart of the reader.
	draftCheck(isset($journal()['current']['candidate']->input()['services']['upnp']), 'The service rules are journaled.');

	// IGMP proxy saved but not applied: a UPnP apply must not take it along; its own apply does.
	$edit(static function (DOMDocument $doc) use ($append): void {
		$append($doc, $doc->documentElement, '<igmpproxy><enable>true</enable></igmpproxy>');
		foreach ([['wan', 'upstream'], ['lan', 'downstream']] as [$name, $type]) {
			$append($doc, $doc->getElementsByTagName('igmpproxy')->item(0), "<igmpentry><ifname>$name</ifname><threshold></threshold><type>$type</type>"
				. '<address>' . ($name === 'wan' ? '10.0.0.0/8' : '192.0.2.0/24') . '</address><descr></descr></igmpentry>');
		}
	});
	ServiceActivation::apply($store, $allow, [ServiceRules::UPNP], $engine());
	draftCheck(!str_contains($text(), 'proto igmp'), 'UPnP loaded the unapplied IGMP proxy.');
	draftCheck(ServiceActivation::apply($store, $allow, [ServiceRules::IGMP], $engine()) === null && str_contains($text(), 'proto igmp')
		&& str_contains($text(), 'miniupnpd'), "IGMP proxy keeps UPnP and loads its passes:\n" . $text());
	$drafted('IGMP proxy');

	// IPsec.
	$edit(static function (DOMDocument $doc) use ($append): void {
		$append($doc, $doc->documentElement, '<ipsec><phase1><ikeid>1</ikeid><interface>wan</interface><protocol>inet</protocol><remote-gateway>203.0.113.7</remote-gateway>'
			. '</phase1><phase2><ikeid>1</ikeid><mode>tunnel</mode><protocol>esp</protocol><localid><type>network</type><address>192.0.2.0</address><netbits>24</netbits></localid>'
			. '<remoteid><type>network</type><address>10.20.0.0</address><netbits>24</netbits></remoteid></phase2></ipsec>');
	});
	draftCheck(ServiceActivation::apply($store, $allow, [ServiceRules::IPSEC], $engine()) === null && str_contains($text(), '203.0.113.7'),
		"IPsec loads its permits:\n" . $text());
	$drafted('IPsec');

	// A caller without the grant loads nothing.
	$loads = $kernel->loads;
	draftCheck(str_contains((string)ServiceActivation::apply($store, static fn() => throw new DomainException('Revoked grant.'), [ServiceRules::IPSEC], $engine()), 'Revoked')
		&& $kernel->loads === $loads, 'The grant is checked before the load.');

	// Captive portal: enabling the zone.
	$enable = static function () use ($edit): void {
		$edit(static function (DOMDocument $doc): void {
			$zone = $doc->getElementsByTagName('lobby')->item(0);
			$zone->appendChild($doc->createElement('enable'));
		});
	};
	$notices = [];
	$notify = static function (Notice $notice) use (&$notices): void { $notices[] = $notice->subject; };
	$enable();
	draftCheck(PortalChange::enforce($engine(), $store, 'lobby', $notify) === [] && str_contains($text(), 'fs:cp-2:block') && $notices === [],
		"The portal rules are loaded:\n" . $text());
	$drafted('Captive Portal');

	// Disabling removes them, still without the draft.
	$disable = static function () use ($edit): void {
		$edit(static function (DOMDocument $doc): void {
			$doc->getElementsByTagName('lobby')->item(0)->getElementsByTagName('enable')->item(0)->remove();
		});
	};
	$disable();
	draftCheck(PortalChange::enforce($engine(), $store, 'lobby', $notify) === [] && !str_contains($text(), 'fs:cp-2'), 'A disabled zone is removed.');
	$drafted('Disabling a zone');

	// Enabling fails (the Ethernet rules are refused): the zone is closed, not left open.
	$enable();
	$kernel->fault = 'refuse-ether';
	$problems = PortalChange::enforce($engine(), $store, 'lobby', $notify);
	draftCheck(count($problems) === 1 && str_contains($problems[0], 'closed') && $notices === ['Captive portal zone closed'], 'The failure is reported: ' . implode(' ', $problems));
	draftCheck(str_contains($text(), 'block drop in quick on em2 from any to ! (self) label "fs:cp-2:closed"') && !str_contains($text(), 'ether '),
		"The zone interface is closed:\n" . $text());
	draftCheck(strpos($text(), 'fs:cp-2:closed') < strpos($text(), 'from 192.0.2.10'), 'The block precedes the configured rules.');
	$drafted('The closed zone');
	// It survives a cold boot, and a later successful save opens the portal properly.
	$kernel->reset();
	$kernel->fault = '';
	draftCheck($engine()->recover() !== '' && str_contains($text(), 'fs:cp-2:closed'), 'The closed zone is restored at boot.');
	draftCheck(PortalChange::enforce($engine(), $store, 'lobby', $notify) === [] && str_contains($text(), 'fs:cp-2:block') && !str_contains($text(), 'fs:cp-2:closed'),
		'A later save replaces the closed stand-in.');

	// When nothing can be loaded at all the operator is told that the zone is open.
	$disable();
	PortalChange::enforce($engine(), $store, 'lobby', $notify);
	$enable();
	$notices = [];
	$kernel->fault = 'refuse';
	$problems = PortalChange::enforce($engine(), $store, 'lobby', $notify);
	draftCheck($notices === ['Captive portal zone not enforced'] && str_contains($problems[0], 'NOT enforced'), 'An open zone is reported.');
	$kernel->fault = '';

	// Rolling the rules back keeps the portal as it is enforced now.
	PortalChange::enforce($engine(), $store, 'lobby', $notify);
	$engine()->apply($engine()->status()['configured_sha256']);
	draftCheck(str_contains($text(), '192.0.2.99'), 'Apply Changes loads the draft.');
	$disable();
	PortalChange::enforce($engine(), $store, 'lobby', $notify);
	$engine()->rollback($journal()['current']['sha256']);
	draftCheck(!str_contains($text(), '192.0.2.99') && !str_contains($text(), 'fs:cp-2'), "Rollback restores the rules and keeps the portal off:\n" . $text());
	echo "Service activation keeps drafts unapplied and closes an unenforceable portal zone.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
