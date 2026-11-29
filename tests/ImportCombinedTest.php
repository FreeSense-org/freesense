<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * One synthetic Development 1.2 appliance that uses many capabilities at once: schedules, shaper and limiters, NAT with NPt,
 * a captive portal with vouchers, DHCP, both DNS services, Dynamic DNS, Wake-on-LAN, UPnP, IGMP proxy and SNMP. The import
 * takes all of it, the shared compiler builds one policy, and activation, journal replay, a service save with an unapplied
 * rule, rollback, the boot rebuild and the synchronization to a peer work on that same generation.
 */
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Dns\Forwarder\ForwarderSettings;
use FreeSense\Dns\ResolverOptions;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\ServiceActivation;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\System\Ha\SyncPayload;
use FreeSense\System\Ha\SyncSections;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function combinedCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$source = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$replace = static function (string $search, string $with) use (&$source): void {
	combinedCheck(substr_count($source, $search) === 1, "The fixture changed: $search");
	$source = str_replace($search, $with, $source);
};
$replace('<descr><![CDATA[Default allow LAN to any rule]]></descr>',
	'<descr><![CDATA[Default allow LAN to any rule]]></descr><sched>office</sched><defaultqueue>qDefault</defaultqueue><dnpipe>slow</dnpipe>');
$replace('</nat>', '<npt><source><address>fd00:1::/64</address></source><destination><address>2001:db8:1::/64</address></destination>'
	. '<interface>wan</interface><descr>Prefix</descr></npt></nat>');
$sections = '<schedules><schedule><name>office</name><timerange><position>1,2,3,4,5,6,7</position><hour>0:00-23:59</hour></timerange></schedule></schedules>'
	. '<shaper><queue><interface>wan</interface><name>wan</name><scheduler>HFSC</scheduler><bandwidth>10</bandwidth><bandwidthtype>Mb</bandwidthtype>'
	. '<enabled>on</enabled><queue><name>qDefault</name><interface>wan</interface><default>default</default><bandwidth>20</bandwidth>'
	. '<bandwidthtype>%</bandwidthtype><enabled>on</enabled></queue></queue></shaper>'
	. '<dnshaper><queue><name>slow</name><number>1</number><enabled>on</enabled><bandwidth><item><bw>5</bw><bwscale>Mb</bwscale><bwsched>none</bwsched></item>'
	. '</bandwidth><mask>none</mask><sched>wf2q+</sched><aqm>droptail</aqm></queue></dnshaper>'
	. '<captiveportal><guests><zone>guests</zone><zoneid>2</zoneid><interface>opt1</interface><enable></enable><auth_method>authserver</auth_method>'
	. '<auth_server>Local Auth - Local Database</auth_server></guests></captiveportal>'
	. '<voucher><guests><charset>abcdef</charset><roll><zone>guests</zone><number>1</number><minutes>5</minutes><count>3</count><used>AA==</used></roll></guests></voucher>'
	. '<unbound><enable></enable><active_interface>lan</active_interface><outgoing_interface>all</outgoing_interface></unbound>'
	. '<dnsmasq><enable></enable><port>5353</port><interface>lan</interface></dnsmasq>'
	. '<dyndnses><dyndns><type>cloudflare</type><host>www</host><domainname>example.org</domainname><password>c2VjcmV0</password><interface>wan</interface>'
	. '<enable></enable></dyndns></dyndnses>'
	. '<dnsupdates><dnsupdate><enable></enable><host>fw.example.org</host><keyname>k</keyname><keydata>c2VjcmV0</keydata><interface>wan</interface><ttl>60</ttl></dnsupdate></dnsupdates>'
	. '<wol><wolentry><interface>lan</interface><mac>00:11:22:33:44:55</mac><descr>PC</descr></wolentry></wol>'
	. '<snmpd><enable></enable><rocommunity>public</rocommunity><pollport>161</pollport><bindip>lan</bindip><modules><mibii></mibii></modules></snmpd>'
	. '<igmpproxy><enable></enable><igmpentry><ifname>wan</ifname><type>upstream</type><address>10.0.0.0/8</address></igmpentry>'
	. '<igmpentry><ifname>lan</ifname><type>downstream</type></igmpentry></igmpproxy>'
	. '<installedpackages><miniupnpd><config><enable>on</enable><enable_upnp>on</enable_upnp><ext_iface>wan</ext_iface><iface_array>lan</iface_array>'
	. '</config></miniupnpd></installedpackages>';
$replace('<aliases>', $sections . '<aliases>');

// ---- Import ------------------------------------------------------------------------------------------------------------------
$result = ConfigurationImporter12::import($source);
combinedCheck($result['report']['unsupported'] === [] && $result['report']['required'] === [],
	'Everything converts: ' . implode(' | ', [...$result['report']['unsupported'], ...$result['report']['required']]));
$document = ConfigurationDocument::parse($result['xml']);
combinedCheck(isset(ShaperDocument::limiters($document)['slow']) && isset(ShaperDocument::shapers($document)['wan']), 'Shaper and limiter.');
combinedCheck(PortalConfig::zone($document, 'guests') !== null, 'Captive portal zone.');
combinedCheck(ForwarderSettings::fromDocument($document)->enabled() && ForwarderSettings::fromDocument($document)->listenPort() === 5353, 'Forwarder on its own port.');
ForwarderSettings::requireFreePort($document);
combinedCheck(!ResolverOptions::snapshot($document)['qname-minimisation'], '1.2 without the element stays without query name minimisation.');

// ---- One compiled generation, replayed from its journaled input --------------------------------------------------------------
$lease = static fn(DOMDocument $doc): WanLease => throw new RuntimeException('This WAN is static.');
$lookup = static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]);
$candidate = SavedCandidate::fromDocument($document, observe: $lease, lookup: $lookup);
foreach (['binat on em0', 'ether anchor', 'nat-anchor "miniupnpd"', 'rdr-anchor "miniupnpd"', 'anchor "miniupnpd"', 'proto igmp', 'queue qDefault',
	'dnpipe', 'altq on em0', '# FreeSense shaper '] as $part) {
	combinedCheck(str_contains($candidate->text, $part), "The generation holds $part:\n" . $candidate->text);
}
combinedCheck($candidate->schedules !== null && $candidate->portal !== null && $candidate->shaper !== null && $candidate->npt !== null && $candidate->services !== null,
	'Schedules, portal, shaper, NPt and service permits are inputs of the generation.');
$again = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, json_decode(json_encode($candidate->input()), true));
combinedCheck($again->text === $candidate->text && $again->tables === $candidate->tables, 'The journaled input rebuilds the same ruleset.');

// ---- Activation, a service save beside a draft, rollback and the boot rebuild -------------------------------------------------
$directory = sys_get_temp_dir() . '/fs-combined-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save($result['xml']);
	$kernel = new TestPacketFilter();
	$engine = static fn(): PolicyActivation => new PolicyActivation($store, new ActivationJournal($directory), $kernel, lookup: Closure::fromCallable($lookup));
	$journal = static fn(): array => (new ActivationJournal($directory))->read();
	$first = $engine()->apply($engine()->status()['configured_sha256']);
	combinedCheck($engine()->status()['active_sha256'] === $first, 'The imported policy is active.');

	$rules = new StoredPolicy($store);
	$rules->replace($rules->read()['revision'], [...$rules->read()['rules'], ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.99', 'destination' => 'any']]);
	$store->editDocument(static function (DOMDocument $doc): array {
		(new DOMXPath($doc))->query('/freesense/installedpackages/miniupnpd/config/enable_upnp')->item(0)->parentNode
			->removeChild((new DOMXPath($doc))->query('/freesense/installedpackages/miniupnpd/config/enable_upnp')->item(0));
		(new DOMXPath($doc))->query('/freesense/installedpackages/miniupnpd/config/enable')->item(0)->textContent = '';
		return [];
	});
	$refused = ServiceActivation::apply($store, static function (): void {}, [ServiceRules::UPNP], $engine());
	$running = $journal()['current']['candidate'];
	combinedCheck($refused === null && !str_contains($running->text, '192.0.2.99') && !str_contains($running->text, 'miniupnpd'),
		"A service save loads its own rules only ($refused):\n" . $running->text);
	combinedCheck($running->portal !== null && $running->shaper !== null && $running->schedules !== null && $running->npt !== null,
		'The other parts of the generation stay.');

	$second = $engine()->apply($engine()->status()['configured_sha256']);
	combinedCheck(str_contains($journal()['current']['candidate']->text, '192.0.2.99'), 'Apply Changes loads the draft.');
	$engine()->rollback($second);
	$back = $journal()['current']['candidate'];
	combinedCheck(!str_contains($back->text, '192.0.2.99') && $back->portal?->input === $running->portal?->input && $back->shaper !== null,
		'Rollback restores the earlier rules and keeps the portal enforced.');

	// The next start after an import builds from the saved configuration.
	ImportedConfiguration::requestRebuild($directory);
	$kernel->reset();
	$boot = (new BootGuard($store, $engine(), new FallbackFirewall($directory)))->ensure();
	combinedCheck($boot['state'] === 'rebuilt', 'Rebuilt at boot: ' . $boot['message']);
	combinedCheck($journal()['current']['candidate']->portal !== null && $journal()['current']['candidate']->shaper !== null, 'Boot enforces portal and shaper.');

	// ---- Every synchronize switch carries the saved document to a peer ---------------------------------------------------------
	$flags = array_keys(SyncSections::standard()->all());
	$sender = $store->document();
	$peer = ConfigurationDocument::parse((string)$sender->saveXML());
	foreach (['captiveportal', 'voucher', 'shaper', 'dnshaper', 'npt', 'unbound', 'dnsmasq', 'wol', 'schedules'] as $tag) {
		foreach (iterator_to_array($peer->documentElement->childNodes) as $node) {
			if ($node instanceof DOMElement && $node->tagName === $tag) $node->remove();
		}
	}
	$wire = json_decode(SyncPayload::build($sender, $flags, false)->json(), true, 8, JSON_THROW_ON_ERROR);
	SyncPayload::decode($wire)->apply($peer);
	$peer = ConfigurationDocument::parse((string)$peer->saveXML());
	$path = new DOMXPath($peer);
	foreach (['captiveportal/guests', 'voucher/guests', 'shaper/queue', 'dnshaper/queue', 'npt/mapping', 'unbound/enable', 'dnsmasq/enable', 'wol/wolentry',
		'schedules/schedule'] as $expected) {
		combinedCheck($path->query("/freesense/$expected")->length > 0, "The peer receives $expected.");
	}

	// ---- Backup areas ----------------------------------------------------------------------------------------------------------
	$present = array_map(static fn(BackupArea $area): string => $area->value, BackupBuilder::presentAreas($store->document()));
	foreach (['shaper', 'dnshaper', 'captiveportal', 'voucher', 'dnsmasq', 'unbound', 'dyndnses', 'wol', 'snmpd', 'nat'] as $area) {
		combinedCheck(in_array($area, $present, true), "Backup offers the area $area.");
	}
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($directory);
}
echo "Combined 1.2 import, compiled generation, activation, service save, rollback, boot, synchronization and backup areas passed.\n";
