<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The automatic non-quick passes precede the user rules, as in 1.2: a floating block without "quick" decides after them. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function orderCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function orderCompile(string $xml): string {
	return SavedCandidate::fromDocument(ConfigurationDocument::parse($xml),
		lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]))->text;
}

/** Nothing after the block may pass traffic on the way out, except what 1.2 also evaluated after the user rules. */
function orderDecides(string $text, string $block): void {
	$lines = explode("\n", $text);
	$at = array_search($block, array_map(static fn(string $line): string => (string)preg_replace('/ (?:label "[^"]*"|ridentifier [0-9]+)/', '', $line), $lines), true);
	orderCheck($at !== false, "Missing: $block\n$text");
	foreach (array_slice($lines, $at + 1) as $line) {
		orderCheck(preg_match('/\Apass out\b/', $line) !== 1 || str_contains($line, 'label "IPsec: '), "A later pass overrides '$block': $line");
	}
}

$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$float = static fn(string $interface, string $to): string => "<rule><type>block</type><floating>yes</floating><interface>$interface</interface>"
	. "<direction>out</direction><ipprotocol>inet</ipprotocol><source><any></any></source><destination><address>$to</address></destination></rule>";
// The forward permits its own traffic (association "pass"), so it has passes of its own to order.
$source = str_replace(['<filter>', "<associated-rule-id><![CDATA[nat_web]]></associated-rule-id>\n\t\t\t<descr><![CDATA[Web]]></descr>"],
	['<filter>' . $float('wan', '203.0.113.9') . $float('lan', '203.0.113.10'), '<associated-rule-id>pass</associated-rule-id><descr><![CDATA[Web]]></descr>'], $full);
$result = ConfigurationImporter12::import($source);
orderCheck($result['report']['unsupported'] === [], 'Converts: ' . implode(' | ', $result['report']['unsupported']));

$text = orderCompile($result['xml']);
orderCheck(str_contains($text, 'label "fs:self-out"') && str_contains($text, 'label "fs:self-route"'), "The firewall's own passes remain:\n$text");
orderDecides($text, 'block drop out on em0 inet from any to 203.0.113.9');
// The port forward's way out onto the LAN must not override a floating block either (1.2 had no pass of its own there).
orderDecides($text, 'block drop out on em1 inet from any to 203.0.113.10');
orderCheck(str_contains($text, 'pass out on em1 ') && !str_contains($text, 'pass out quick on em1 inet proto tcp'), "The forward still leaves through the LAN:\n$text");

// The same with IPsec: the enc0 pass precedes the user rules; IKE and ESP follow them as in 1.2.
$ipsec = str_replace('</freesense>', '<ipsec><phase1><ikeid>1</ikeid><interface>wan</interface><remote-gateway>203.0.113.5</remote-gateway>'
	. '<protocol>inet</protocol><iketype>ikev2</iketype></phase1></ipsec></freesense>', (string)preg_replace('~<ipsec>.*</ipsec>|<ipsec\s*/>~s', '', $result['xml']));
$text = orderCompile($ipsec);
$enc = strpos($text, 'pass out on enc0 all');
orderCheck($enc !== false && $enc < strpos($text, 'block drop out on em0 inet from any to 203.0.113.9'), "enc0 passes before the floating rules:\n$text");
orderDecides($text, 'block drop out on em0 inet from any to 203.0.113.9');

// Without floating rules the order of the user rules is unchanged and the own passes precede them.
$text = orderCompile(ConfigurationImporter12::import((string)preg_replace('~<rule>\s*<type>block</type>\s*<floating>yes</floating>.*?</rule>~s', '', $full))['xml']);
orderCheck(strpos($text, 'label "fs:self-out"') < strpos($text, 'Default allow LAN to any rule'), "Own passes before the user rules:\n$text");

echo "The automatic passes precede the user rules.\n";
