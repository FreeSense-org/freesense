<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\UrlAlias;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Firewall\Aliases\UrlAliasService;
use FreeSense\Firewall\Aliases\UrlDownload;
use FreeSense\Firewall\Aliases\UrlList;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Http\Firewall\UrlAliasForm;
use FreeSense\Notifications\Notice;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function urlCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function urlRefused(Closure $call, string $message): void {
	try {
		$call();
	} catch (InvalidArgumentException | RuntimeException) {
		return;
	}
	throw new RuntimeException($message);
}

// Parsing as 1.2: comments, first word, ports with either range sign, host names, and never a truncated list.
$resolve = static fn(string $name): array => $name === 'bad.example.org' ? ['192.0.2.99'] : [];
urlCheck(UrlList::read(["# list\r\n", '; note', '192.0.2.7 ; SBL1', '198.51.100.0/24', 'bad.example.org', '<html>', '', '2001:DB8::1'], false, 10, $resolve)
	=== ['192.0.2.7', '192.0.2.99', '198.51.100.0/24', '2001:db8::1'], 'Address list.');
urlCheck(UrlList::read(['80', '8000-8010 # web', 'http', '70000'], true, 10) === ['80', '8000:8010'], 'Port list.');
urlRefused(static fn() => UrlList::read(['192.0.2.1', '192.0.2.2'], false, 1), 'A list beyond the limit is refused.');
urlRefused(static fn() => UrlAlias::of('two', 'urltable', ['https://a.example/x', 'https://b.example/y']), 'A table takes one URL.');
urlRefused(static fn() => UrlAlias::of('file', 'url', ['file:///etc/passwd']), 'Only http and https.');

$dir = sys_get_temp_dir() . '/fs-urlalias-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
mkdir("$dir/lists", 0700);
putenv("FREESENSE_URL_TABLE_DIR=$dir/lists");
try {
	// A 1.2 configuration with the downloaded alias types converts; rules reference externally filled tables.
	$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
	$source = str_replace('<aliases>', '<aliases>'
		. '<alias><name>blocklist</name><type>urltable</type><url>https://lists.example.org/drop.txt</url><updatefreq>3</updatefreq></alias>'
		. '<alias><name>feeds</name><type>url</type><aliasurl>https://lists.example.org/a.txt</aliasurl><aliasurl>http://lists.example.org/b.txt</aliasurl><address>203.0.113.9</address></alias>'
		. '<alias><name>feedports</name><type>url_ports</type><aliasurl>https://lists.example.org/p.txt</aliasurl><address>8081 8082</address></alias>', $full);
	$source = str_replace('<filter>', '<filter><rule><type>block</type><interface>wan</interface><source><address>blocklist</address></source><destination><any/></destination><descr>Drop</descr></rule>'
		. '<rule><type>pass</type><interface>lan</interface><protocol>tcp</protocol><source><address>feeds</address><not/></source><destination><any/><port>feedports</port></destination><descr>Others</descr></rule>', $source);
	$result = ConfigurationImporter12::forAppliance($source, true);
	// The block rule on the never stored list is the one thing to accept.
	urlCheck(count($result['report']['unsupported']) === 1 && str_contains($result['report']['unsupported'][0], 'NOT enforced')
		&& $result['report']['required'] === [], 'URL aliases convert: ' . implode(' | ', $result['report']['unsupported']));
	$doc = ConfigurationDocument::parse($result['xml']);
	$entries = UrlAliases::entries($doc);
	urlCheck($entries['blocklist']->days === 3 && count($entries['feeds']->urls) === 2 && $entries['feeds']->members === ['203.0.113.9']
		&& $entries['feedports']->members === ['8081', '8082'], 'Stored aliases.');
	urlCheck(in_array('blocklist', AliasCatalog::Addresses->names($doc), true) && !in_array('blocklist', array_column(AliasCatalog::Addresses->draft($doc)['aliases'], 'name'), true)
		&& in_array('feedports', AliasCatalog::Ports->names($doc), true), 'Names offered to rules.');
	$table = UrlTables::tableName('blocklist');
	$text = SavedCandidate::fromDocument($doc, lookup: static fn(array $n): array => array_fill_keys($n, [4 => ['192.0.2.80'], 6 => []]),
		observe: static fn() => throw new RuntimeException('no lease'))->text;
	urlCheck(str_contains($text, "from <$table>") && !str_contains($text, "table <$table>"), "The rule references the external table:\n$text");
	urlCheck(!str_contains($text, UrlTables::tableName('feeds')), 'A pass rule inverting a never downloaded list is left out.');
	// One dual pass is still one stored rule. Dropping its inversion must also remove both compiled halves.
	$dualSource = str_replace('<protocol>tcp</protocol><source><address>feeds</address>', '<ipprotocol>inet46</ipprotocol><protocol>tcp</protocol><source><address>feeds</address>', $source);
	$dualXml = ConfigurationImporter12::forAppliance($dualSource, true)['xml'];
	$dual = SavedCandidate::fromDocument(ConfigurationDocument::parse($dualXml), lookup: static fn(array $n): array => array_fill_keys($n, [4 => ['192.0.2.80'], 6 => []]));
	urlCheck(!str_contains($dual->text, UrlTables::tableName('feeds')) && str_contains($dual->text, "from <$table>") && !in_array('Others', array_column($dual->rules, 'description'), true), 'Unavailable dual inversion changed another rule or left one half open.');
	$replay = SavedCandidate::fromInput($dual->ruleRevision, $dual->natRevision, $dual->input());
	urlCheck($replay->text === $dual->text && $replay->input() === $dual->input(), 'Omitted dual inversion changed the journal generation.');
	$refused = ConfigurationImporter12::analyse(str_replace('<type>url_ports</type>', '<type>urltable_ports</type><url>https://lists.example.org/p.txt</url>', $source));
	urlCheck(str_contains(implode(' ', $refused['report']['unsupported']), 'feedports'), 'A port table without entries is listed.');

	// Downloads: all or nothing, the last good list stays, a failure is reported once.
	$store = new ConfigurationStore($dir);
	$store->save($result['xml']);
	$bodies = ['https://lists.example.org/drop.txt' => "192.0.2.1\n192.0.2.2\n", 'https://lists.example.org/a.txt' => "198.51.100.1\n",
		'http://lists.example.org/b.txt' => null, 'https://lists.example.org/p.txt' => "8083\n"];
	$loaded = $notices = [];
	$tables = new UrlTables(command: static function (array $argv) use (&$loaded): CommandOutput {
		$loaded[] = $argv[3];
		return new CommandOutput(0, '');
	});
	$service = new UrlAliasService($store, $tables, static function (string $url, string $file, int $limit) use (&$bodies): void {
		if ($bodies[$url] === null) throw new RuntimeException('The server could not be reached.');
		file_put_contents($file, $bodies[$url]);
	}, static fn() => null, static function (Notice $notice) use (&$notices): void {
		$notices[] = $notice;
	});
	$first = $service->update(now: 1000);
	urlCheck($first['blocklist']['changed'] && $first['blocklist']['entries'] === 2, 'First download.');
	urlCheck($first['feeds']['error'] !== '' && file_get_contents($tables->file('feeds')) === "203.0.113.9\n", 'One failed feed keeps the imported list.');
	urlCheck(UrlAliases::entries($store->document())['feedports']->members === ['8083'], 'A port list is stored in the configuration.');
	urlCheck(count($notices) === 1, 'One notice.');
	$bodies['https://lists.example.org/drop.txt'] = "<html>maintenance</html>\n";
	$again = $service->update(true, now: 2000);
	urlCheck($again['blocklist']['error'] !== '' && file_get_contents($tables->file('blocklist')) === "192.0.2.1\n192.0.2.2\n",
		'A list without entries never empties a block list.');
	$bodies['https://lists.example.org/drop.txt'] = null;
	$service->update(true, now: 3000);
	urlCheck($tables->stored('blocklist') && count($notices) === 2, 'A failing download keeps the list and is not repeated.');
	$bodies['https://lists.example.org/drop.txt'] = "192.0.2.3\n";
	$bodies['http://lists.example.org/b.txt'] = "198.51.100.2\n";
	$service->update(now: 4000);
	urlCheck(file_get_contents($tables->file('feeds')) === "198.51.100.1\n198.51.100.2\n", 'Both feeds merge.');
	$refresher = $service->refresher($store->document());
	$blocklist = UrlAliases::entries($store->document())['blocklist'];
	urlCheck(!$refresher->due($blocklist, 4000 + 86400) && $refresher->due($blocklist, 4000 + 3 * 86400), 'The update frequency in days.');
	$text = SavedCandidate::fromDocument($store->document(), lookup: static fn(array $n): array => array_fill_keys($n, [4 => ['192.0.2.80'], 6 => []]))->text;
	urlCheck(str_contains($text, '! <' . UrlTables::tableName('feeds') . '>'), 'The inverted rule applies once the list exists.');

	// The editor downloads before it saves, and refuses a list it cannot fetch.
	$revision = static fn(): string => UrlAliases::draft($store->document())['revision'];
	$save = static fn(array $values) => UrlAliasForm::Save->run($store, ['revision' => $revision()] + $values, static function (): void {}, $service);
	$bodies['https://lists.example.org/new.txt'] = "203.0.113.4\n";
	$save(['name' => 'fresh', 'type' => 'urltable', 'urls' => ['https://lists.example.org/new.txt'], 'days' => 2]);
	urlCheck(file_get_contents($tables->file('fresh')) === "203.0.113.4\n" && isset(UrlAliases::entries($store->document())['fresh']), 'Saved with its list.');
	$bodies['https://lists.example.org/gone.txt'] = null;
	try {
		$save(['name' => 'gone', 'type' => 'urltable', 'urls' => ['https://lists.example.org/gone.txt']]);
		throw new LogicException('A list that cannot be downloaded was saved.');
	} catch (FreeSense\Http\FormError) {
	}
	urlRefused(static fn() => UrlAliases::remove($store->document(), $revision(), 'blocklist'), 'A referenced alias cannot be removed.');
	$document = $store->document();
	urlRefused(static fn() => AliasCatalog::Addresses->put($document, AliasCatalog::Addresses->draft($document)['revision'], 'nested', ['@blocklist']),
		'A downloaded table is not nested.');
	$listing = UrlAliasForm::listing($store->document());

	// The downloader: status, size limit, redirects and a cut off body, against a local server.
	file_put_contents("$dir/server.php", '<?php $s = stream_socket_server("tcp://127.0.0.1:0"); echo parse_url("tcp://" . stream_socket_get_name($s, false), PHP_URL_PORT), "\n";
		while ($c = @stream_socket_accept($s, 20)) { $line = fgets($c); while (trim((string)fgets($c)) !== "") {} $path = explode(" ", $line)[1];
		$send = match ($path) { "/list" => "200 OK\r\nContent-Length: 10\r\n\r\n192.0.2.1\n", "/moved" => "302 Found\r\nLocation: /list\r\n\r\n",
		"/short" => "200 OK\r\nContent-Length: 50\r\n\r\n192.0.2.1\n",
		"/chunked" => "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n192.\r\n6;x=y\r\n0.2.1\n\r\n0\r\n\r\n",
		"/unterminated" => "200 OK\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n192.0.2.1\n\r\n",
		"/midchunk" => "200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFF\r\n192.0.2.1\n",
		"/unsized" => "200 OK\r\n\r\n192.0.2.1\n", default => "404 Not Found\r\n\r\nno" };
		fwrite($c, "HTTP/1.1 $send"); fclose($c); }');
	$server = proc_open([PHP_BINARY, "$dir/server.php"], [1 => ['pipe', 'w']], $pipes);
	$base = 'http://127.0.0.1:' . trim((string)fgets($pipes[1]));
	$download = new UrlDownload();
	$download->fetch("$base/moved", "$dir/out", 100);
	urlCheck(file_get_contents("$dir/out") === "192.0.2.1\n", 'Download after a redirect.');
	urlRefused(static fn() => $download->fetch("$base/list", "$dir/out", 5), 'Size limit.');
	urlRefused(static fn() => $download->fetch("$base/short", "$dir/out", 100), 'A cut off download is refused.');
	urlRefused(static fn() => $download->fetch("$base/missing", "$dir/out", 100), 'Only status 200.');
	$download->fetch("$base/chunked", "$dir/out", 100);
	urlCheck(file_get_contents("$dir/out") === "192.0.2.1\n", 'A chunked reply is put together.');
	urlRefused(static fn() => $download->fetch("$base/chunked", "$dir/out", 5), 'Size limit of a chunked reply.');
	urlRefused(static fn() => $download->fetch("$base/unterminated", "$dir/out", 100), 'A chunked reply without its last chunk is refused.');
	urlRefused(static fn() => $download->fetch("$base/midchunk", "$dir/out", 100), 'A reply cut inside a chunk is refused.');
	urlRefused(static fn() => $download->fetch("$base/unsized", "$dir/out", 100), 'A reply that may be cut anywhere is refused.');
	proc_terminate($server);
	proc_close($server);
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
echo "URL aliases convert from 1.2, download all or nothing within limits, keep the last good list and never open an inverted pass.\n";
