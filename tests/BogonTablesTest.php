<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\BogonTables;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/* "Block bogon networks": per-interface blocks, the shipped/downloaded lists, validation, update interval and table loading. */
function bogonCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$shipped = dirname(__DIR__) . '/src/usr/local/share/FreeSense/bogons';
bogonCheck(count(BogonTables::read((string)file_get_contents("$shipped/bogons"), 'bogons')) === 10
	&& count(BogonTables::read((string)file_get_contents("$shipped/bogonsv6"), 'bogonsv6')) >= 5, 'The shipped initial lists are missing or invalid.');

$xml = static fn(string $wan, string $system = ''): string => '<freesense format="2.0"><system>' . $system . '</system><interfaces>'
	. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr>' . $wan . '</wan></interfaces></freesense>';
$doc = ConfigurationDocument::parse($xml('<blockbogons/>'));
bogonCheck(BogonTables::devices($doc) === ['em1'] && BogonTables::interval($doc) === 'monthly', 'Devices or default interval.');
$host = HostDefaults::fromDocument($doc);
$blocks = $host->blocks(new DefaultRuleLogging(block: true));
bogonCheck(str_contains($blocks, "block drop in log quick on em1 inet from <bogons> to any label \"fs:bogons\"\n")
	&& str_contains($blocks, "block drop in log quick on em1 inet6 from <bogonsv6> to any label \"fs:bogons\"\n") && $host->bogonTables() === ['bogons', 'bogonsv6'],
	'Bogon blocks: ' . $blocks);
// The IPv6 table raises the PF table entry limit as 1.2 did; the saved form value stays untouched.
bogonCheck(PfOptionsConfig::compiled($doc)->maximumTableEntries === BogonTables::TABLE_ENTRIES && PfOptionsConfig::options($doc)->maximumTableEntries === null
	&& str_contains(SavedCandidate::fromDocument($doc)->text, 'set limit table-entries 400000'), 'Table entry limit.');
$plain = ConfigurationDocument::parse($xml(''));
bogonCheck(HostDefaults::fromDocument($plain)->bogonTables() === [] && !str_contains(SavedCandidate::fromDocument($plain)->text, 'bogons')
	&& PfOptionsConfig::compiled($plain)->maximumTableEntries === null, 'No bogon blocks without the interface option.');
bogonCheck(BogonTables::interval(ConfigurationDocument::parse($xml('', '<bogons><interval>daily</interval></bogons>'))) === 'daily', 'Stored interval.');

// Lists: validation, fc00::/7 left to Block private networks, atomic store, due logic, file selection and loading.
foreach ([['bogons', "10.0.0.0/8\nnot-a-network\n"], ['bogons', "2001:db8::/32\n"], ['bogonsv6', "192.0.2.0/24\n"], ['other', "10.0.0.0/8\n"]] as [$table, $text]) {
	try {
		BogonTables::read($text, $table);
		throw new LogicException("Accepted a bad $table list.");
	} catch (InvalidArgumentException) {
	}
}
bogonCheck(BogonTables::read("# comment\n2001:db8::/32\nfc00::/7\n\n", 'bogonsv6') === ['2001:db8::/32'], 'fc00::/7 must be skipped.');
$dir = sys_get_temp_dir() . '/fs-bogons-' . bin2hex(random_bytes(6));
$calls = [];
$tables = new BogonTables($shipped, $dir, static function (array $argv) use (&$calls): CommandOutput {
	$calls[] = $argv;
	return new CommandOutput(0, '');
});
try {
	bogonCheck($tables->file('bogons') === "$shipped/bogons" && $tables->due('monthly', time()), 'Before the first download the shipped list is used.');
	bogonCheck($tables->store('bogons', "0.0.0.0/8\n100.64.0.0/10\n") === 2 && $tables->file('bogons') === "$dir/bogons" && !$tables->due('monthly', time())
		&& $tables->due('daily', time() + 86400), 'Store or due.');
	try {
		$tables->store('bogonsv6', "fc00::/7\n");
		throw new LogicException('An empty list was stored.');
	} catch (InvalidArgumentException) {
	}
	bogonCheck($tables->load('bogons') === 2 && $calls === [['/sbin/pfctl', '-q', '-t', 'bogons', '-T', 'replace', '-f', "$dir/bogons"]], 'Load argv: ' . json_encode($calls));
	bogonCheck($tables->loadFor($host) === ['bogons' => 2, 'bogonsv6' => count(BogonTables::read((string)file_get_contents("$shipped/bogonsv6"), 'bogonsv6'))],
		'loadFor follows the policy.');
} finally {
	foreach (glob("$dir/{,.}*", GLOB_BRACE) ?: [] as $file) {
		if (is_file($file)) unlink($file);
	}
	@rmdir($dir);
}
echo "BogonTablesTest OK\n";
