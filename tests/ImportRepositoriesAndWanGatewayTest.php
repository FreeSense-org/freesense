<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Routing\DynamicGatewayForm;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\System\Packages\PackageRepositoryFiles;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function carried(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');

// Custom package repositories keep their elements, order and identifiers; the owner's rules decide which are accepted.
$hex = str_repeat('ab', 32);
$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$body = (string)preg_replace('/-----[A-Z ]+-----|\s+/', '', openssl_pkey_get_details($key)['key']);
$repo = static fn(string $id, string $name, string $url, string $type, string $data, string $flags): string => "<pkgrepo><id>$id</id><name>$name</name>"
	. "<descr>Mirror $name</descr><url>$url</url><signature_type>$type</signature_type><keydata>$data</keydata>$flags</pkgrepo>";
$source = str_replace('<gateways>', '<packagerepos>'
	. $repo('0123456789ab', 'acme', 'https://pkg.example.com/repo', 'fingerprints', $hex, '<enable></enable>')
	. $repo('ba9876543210', 'signed', 'https://pkg.example.net/repo', 'pubkey', $body, '')
	. $repo('111111111111', 'freebsd-mine', 'https://pkg.example.org/repo', 'fingerprints', $hex, '<enable></enable>')
	. $repo('222222222222', 'loose', 'https://pkg.example.org/loose', 'none', '', '<enable></enable>')
	. $repo('333333333333', 'plain', 'http://pkg.example.org/plain', 'fingerprints', $hex, '')
	. '<freebsd></freebsd></packagerepos><gateways>', $full);
$report = ConfigurationImporter12::analyse($source);
$repositories = new PackageRepositories(ConfigurationDocument::parse($report['xml']));
$all = $repositories->all();
carried(array_column($all, 'name') === ['acme', 'signed'] && array_column($all, 'id') === ['0123456789ab', 'ba9876543210'], 'Accepted repositories are kept in order.');
carried($all[0]->key === $hex && $all[0]->enable && $all[1]->key === $body && !$all[1]->enable && $all[1]->signatureType === 'pubkey'
	&& $all[0]->url === 'https://pkg.example.com/repo' && $all[0]->descr === 'Mirror acme', 'Keys, flags and fields are kept.');
carried($repositories->freebsdEnabled(), 'The FreeBSD repository stays switched on.');
$listed = implode("\n", $report['report']['unsupported']);
foreach (['freebsd-mine', 'loose', 'plain'] as $name) {
	carried(str_contains($listed, "Package repository \"$name\" is not imported: "), "The refused repository $name is reported: $listed");
}
carried(count($report['report']['unsupported']) === 3 && $report['report']['required'] === [], 'Only the refused ones are reported: ' . $listed);
carried(count((new PackageRepositoryFiles())->render($all, true)) > 3, 'The imported repositories render to pkg files.');

// The WAN's own gateway keeps weight, monitoring and thresholds on the built-in gateway.
$item = "<gateway_item>\n\t\t\t<interface>wan</interface>\n\t\t\t<gateway>198.51.100.1</gateway>\n\t\t\t<name>WANGW</name>\n\t\t\t<ipprotocol>inet</ipprotocol>\n\t\t</gateway_item>";
$wan = static fn(string $extra): string => '<gateway_item><interface>wan</interface><gateway>198.51.100.1</gateway><name>WANGW</name><ipprotocol>inet</ipprotocol>'
	. "$extra</gateway_item>";
carried(str_contains($full, $item), 'The fixture changed.');
$result = ConfigurationImporter12::analyse(str_replace([$item, '<tracker>0100000101</tracker>'], [$wan('<weight>3</weight><monitor>192.0.2.53</monitor>'
	. '<latencylow>300</latencylow><latencyhigh>900</latencyhigh><monitor_disable></monitor_disable><descr>Fibre</descr>')
	. '<gateway_group><name>Solo</name><item>WANGW|1|address</item><trigger>down</trigger></gateway_group>', '<tracker>0100000101</tracker><gateway>Solo</gateway>'], $full));
carried($result['report']['unsupported'] === [], 'The WAN settings convert: ' . implode(' | ', $result['report']['unsupported']));
$doc = ConfigurationDocument::parse($result['xml']);
carried(StaticRouting::definitions($doc)['gateways'] === [], 'No second gateway is made for the WAN.');
$row = RoutingLinks::fromDocument($doc)->defaults['wan4'];
carried($row['name'] === 'WAN default IPv4' && $row['weight'] === 3 && $row['monitor'] === '192.0.2.53' && $row['latencylow'] === 300
	&& $row['latencyhigh'] === 900 && $row['monitor_disabled'] === true && $row['description'] === 'Fibre', 'WAN row: ' . json_encode($row));
$approval = GatewayGroupGeneration::candidate($doc, GatewayGroups::draft($doc)['revision']);
carried($approval->weights === ['wan4' => 3] && GatewayGroupGeneration::fromInput($approval->input())->digest === $approval->digest,
	'A group keeps the weight of the WAN gateway through its stored approval.');

// Settings the owner refuses are reported, not applied.
$bad = ConfigurationImporter12::analyse(str_replace($item, $wan('<latencylow>900</latencylow><latencyhigh>100</latencyhigh>'), $full));
carried(str_contains(implode("\n", $bad['report']['unsupported']), 'Gateway "WANGW": its monitor settings are not applied: '), 'Invalid thresholds are reported.');
carried(!isset(RoutingLinks::fromDocument(ConfigurationDocument::parse($bad['xml']))->defaults['wan4']['latencylow']), 'Invalid thresholds are not applied.');

// System > Routing > Gateways edits the same item; the weight stays.
$directory = sys_get_temp_dir() . '/fs20-wangw-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save($result['xml']);
	$document = $store->document();
	$saved = DynamicGatewayForm::Save->execute($store, ['revision' => StaticRouting::draft($document)['revision'], 'name' => 'WAN default IPv4',
		'monitor' => '192.0.2.99', 'force_down' => true, 'latencylow' => 200, 'latencyhigh' => 500, 'description' => ''], static function (): void {});
	$after = $store->document();
	$row = RoutingLinks::fromDocument($after)->defaults['wan4'];
	carried($row['monitor'] === '192.0.2.99' && $row['force_down'] === true && $row['weight'] === 3 && !isset($row['latencylow'], $row['monitor_disabled']),
		'The saved WAN row: ' . json_encode($row));
	carried((new DOMXPath($after))->query('/freesense/gateways/gateway_item')->length === 1, 'The imported item is edited, not duplicated.');
	$targets = (new GatewayMonitor($store, $directory . '/monitor'))->targets($after);
	carried($targets['wan4']['monitor'] === '192.0.2.99' && $targets['wan4']['force_down'] && $targets['wan4']['host_route'], 'The monitor follows the saved settings.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($directory);
}

echo "Imported repositories and WAN gateway settings passed.\n";
