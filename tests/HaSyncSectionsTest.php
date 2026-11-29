<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * Every "Synchronize ..." switch has to carry the elements the 2.0 owners read. The sender is a converted 1.2
 * configuration, so its sections have the shapes the firewall, NAT, routing and schedule owners write.
 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\Ha\SyncPayload;
use FreeSense\System\Ha\SyncSections;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function haSectionsCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$source = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$source = str_replace(['<aliases>', '<descr><![CDATA[Default allow LAN to any rule]]></descr>'], [
	'<schedules><schedule><name>office</name><timerange><position>1</position><hour>8:00-17:00</hour></timerange></schedule></schedules>'
	. '<staticroutes><route><network>10.20.0.0/16</network><gateway>BACKUPGW</gateway></route></staticroutes><aliases>',
	'<descr><![CDATA[Office rule]]></descr><sched>office</sched>'], $source);
$source = str_replace('<defaultgw4>WANGW</defaultgw4>', '<gateway_item><interface>wan</interface><gateway>198.51.100.9</gateway><name>BACKUPGW</name>'
	. '<ipprotocol>inet</ipprotocol></gateway_item><gateway_group><name>Failover</name><item>WANGW|1|address</item><item>BACKUPGW|2|address</item>'
	. '<trigger>down</trigger></gateway_group><defaultgw4>WANGW</defaultgw4>', $source);
$sender = ConfigurationDocument::parse(ConfigurationImporter12::import($source)['xml']);
haSectionsCheck(count(StoredPolicy::fromDocument($sender)['rules']) === 11 && PortForwards::draft($sender)['forwards'] !== []
	&& OneToOneMappings::draft($sender)['mappings'] !== [] && StaticRouting::definitions($sender)['routes'] !== [], 'The sender has every section.');

// The receiver has the same interfaces and none of the policy.
$bare = ConfigurationDocument::parse((string)$sender->saveXML());
foreach (['firewall', 'interface_groups', 'schedules', 'aliases', 'nat', 'port_forwards', 'one_to_one', 'static_routing', 'gateway_groups', 'gateways', 'filter'] as $tag) {
	foreach (iterator_to_array($bare->documentElement->childNodes) as $node) {
		if ($node instanceof DOMElement && $node->tagName === $tag) {
			$node->remove();
		}
	}
}

$send = static function (array $flags) use ($sender, $bare): DOMDocument {
	$target = ConfigurationDocument::parse((string)$bare->saveXML());
	$wire = json_decode(SyncPayload::build($sender, $flags, false)->json(), true, 8, JSON_THROW_ON_ERROR);
	SyncPayload::decode($wire)->apply($target);
	return ConfigurationDocument::parse((string)$target->saveXML());
};

// The rules arrive with the groups and schedules they name. Aliases are their own switch, as in 1.2.
$peer = $send(['synchronizerules', 'synchronizealiases', 'synchronizestaticroutes']);
haSectionsCheck(StoredPolicy::fromDocument($peer)['rules'] === StoredPolicy::fromDocument($sender)['rules'], 'The peer holds the rules of the sender.');
haSectionsCheck(InterfaceGroups::catalog($peer) == InterfaceGroups::catalog($sender), 'The interface groups the rules name.');
haSectionsCheck(array_keys(Schedules::entries($peer)) === ['office'], 'The schedules the rules name.');
haSectionsCheck(StaticRouting::definitions($peer) === StaticRouting::definitions($sender), 'Static gateways and routes.');
haSectionsCheck((new DOMXPath($peer))->query('/freesense/gateway_groups/group')->length === 1
	&& (new DOMXPath($peer))->evaluate('string(/freesense/gateways/defaultgw4)') === (new DOMXPath($sender))->evaluate('string(/freesense/gateways/defaultgw4)'),
	'Gateway groups and the default gateway.');

$peer = $send(['synchronizenat', 'synchronizealiases']);
haSectionsCheck(OutboundMappings::draft($peer)['mappings'] === OutboundMappings::draft($sender)['mappings']
	&& OutboundMappings::draft($peer)['mode'] === 'hybrid', 'Outbound NAT.');
haSectionsCheck(PortForwards::draft($peer)['forwards'] === PortForwards::draft($sender)['forwards'], 'Port forwards.');
haSectionsCheck(OneToOneMappings::draft($peer)['mappings'] === OneToOneMappings::draft($sender)['mappings'], '1:1 mappings.');

// A sender without any rule empties the peer's list instead of leaving old rules behind.
$empty = ConfigurationDocument::parse((string)$sender->saveXML());
$empty->getElementsByTagName('firewall')->item(0)->remove();
$target = ConfigurationDocument::parse((string)$sender->saveXML());
SyncPayload::build($empty, ['synchronizerules'], false)->apply($target);
haSectionsCheck(StoredPolicy::fromDocument($target)['rules'] === [], 'Removed rules are removed on the peer.');

// Attributes are accepted on firewall rules only, with plain names.
// Every part of a section travels, empty or not: pad to the section's own number of parts.
$refused = static function (string $flag, array $texts): bool {
	$texts = array_pad($texts, count(SyncSections::standard()->find($flag)->parts), '');
	try {
		SyncPayload::decode(['version' => SyncPayload::VERSION, 'adminsync' => false, 'sections' => [$flag => $texts]]);
	} catch (InvalidArgumentException) {
		return true;
	}
	return false;
};
haSectionsCheck(!$refused('synchronizerules', ['<firewall><rule action="block"/></firewall>']), 'Rule fields are attributes.');
foreach (['<firewall a="1"/>', '<firewall><other a="1"/></firewall>', '<firewall><rule><x a="1"/></rule></firewall>',
	'<firewall><rule xmlns:q="urn:q" q:a="1"/></firewall>', '<firewall><rule xml:lang="en"/></firewall>', '<firewall><rule A-b="1"/></firewall>'] as $hostile) {
	haSectionsCheck($refused('synchronizerules', [$hostile]), "Refused: $hostile");
}
haSectionsCheck($refused('synchronizealiases', ['<aliases><rule a="1"/></aliases>']), 'No attributes outside the firewall section.');

echo "High availability section checks passed.\n";
