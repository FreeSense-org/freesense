<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\FilterLog\FilterLogWorker;
use FreeSense\Http\Logs\ClearLogForm;
use FreeSense\Http\Logs\LogPolicyForm;
use FreeSense\Http\Logs\PackageLogPage;
use FreeSense\System\Logs\LocalLogFiles;
use FreeSense\System\Logs\LogCatalog;
use FreeSense\System\Logs\LogPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/* Leftovers of the System Logs port: PF log flags, IP option logging, firewall log reset, Packages log page, configuration history
 * attribution, boot reconciliation and the 1.2 import of the syslog keys. Synthetic data only. */
$check = static function (bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException($what);
};
$dir = sys_get_temp_dir() . '/fs-logs-rest-' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
register_shutdown_function(static function () use ($dir): void {
	$remove = static function (string $path) use (&$remove): void {
		foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
			if (basename($entry) === '.' || basename($entry) === '..') continue;
			is_dir($entry) && !is_link($entry) ? $remove($entry) : @unlink($entry);
		}
		@rmdir($path);
	};
	$remove($dir);
});

// 1.2 import of the syslog keys: every element survives under its pinned name and means what it meant.
$legacy = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
$syslog = '<syslog><filterdescriptions>1</filterdescriptions><nentries>40</nentries><reverse/><default_log_level>warning</default_log_level>'
	. '<format>rfc5424</format><disablelocallogging/><nologbogons/><nologprivatenets/><nologlinklocal4/><nologipoptions/><nolognginx/>'
	. '<logconfigchanges>disabled</logconfigchanges><logfilesize>1000000</logfilesize><rotatecount>5</rotatecount><logcompressiontype>gzip</logcompressiontype>'
	. '<system_settings><nentries>20</nentries><cronorder>forward</cronorder></system_settings><filter_settings><rotatecount>3</rotatecount></filter_settings></syslog>';
$config = preg_replace('~<syslog>.*?</syslog>~s', $syslog, $legacy, 1, $count);
$check($count === 1 && is_string($config), 'the 1.2 fixture has a syslog section');
$imported = ConfigurationImporter12::import($config);
$doc = ConfigurationDocument::parse($imported['xml']);
$policy = LogPolicy::draft($doc);
$check($policy['default_log_level'] === 'warning' && $policy['format'] === 'rfc5424' && $policy['disablelocallogging'] && !$policy['logbogons']
	&& !$policy['logprivatenets'] && !$policy['loglinklocal4'] && !$policy['logipoptions'] && !$policy['lognginx'] && !$policy['logconfigchanges'], 'imported log policy');
$check(!LogPolicy::logsConfigChanges($doc), 'logconfigchanges=disabled is read');
$xp = new DOMXPath($doc);
foreach (['nentries' => '40', 'logfilesize' => '1000000', 'rotatecount' => '5', 'logcompressiontype' => 'gzip'] as $name => $value) {
	$check($xp->evaluate("string(/freesense/syslog/$name)") === $value, "the $name key is kept");
}
$check($xp->evaluate('string(/freesense/syslog/system_settings/nentries)') === '20' && $xp->evaluate('string(/freesense/syslog/filter_settings/rotatecount)') === '3',
	'per-log settings are kept');
// The PF rules follow the imported switches, and saving the policy again changes nothing else.
$host = HostDefaults::fromDocument($doc);
$check(($host->input['quiet'] ?? null) === ['bogons', 'linklocal4'], 'imported switches silence the link-local and bogon rules');
$sections = static function (DOMDocument $d): array {
	$out = [];
	foreach ($d->documentElement->childNodes as $node) if ($node instanceof DOMElement && $node->tagName !== 'syslog') $out[] = $node->C14N();
	return $out;
};
$before = $sections($doc);
LogPolicy::save($doc, ['revision' => $policy['revision']] + $policy);
$check($sections($doc) === $before && LogPolicy::draft($doc) === $policy, 'saving the same policy leaves the other sections byte for byte');

// PF log flags: logged by default, quiet when the pinned switch is off.
$base = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><blockbogons/></lan></interfaces>%s</freesense>';
$logged = HostDefaults::fromDocument(ConfigurationDocument::parse(sprintf($base, '')));
$text = $logged->blocks(new DefaultRuleLogging());
$check(str_contains($text, 'block drop in log quick inet from 169.254.0.0/16') && !array_key_exists('quiet', $logged->input), 'link-local blocks are logged by default');
$quiet = HostDefaults::fromDocument(ConfigurationDocument::parse(sprintf($base, '<syslog><nologbogons/></syslog>')));
$text = $quiet->blocks(new DefaultRuleLogging(block: true));
$check($quiet->input['quiet'] === ['bogons'] && str_contains($text, 'block drop in log quick inet from 169.254.0.0/16') && !str_contains($text, 'in log quick on em0 inet from <'),
	'nologbogons silences the bogon rules only');

// IP option logging: reason 8 frames are dropped when nologipoptions is set (filterlog -r 8 in 1.2).
$frame = str_repeat("\0", 72);
$frame[0] = chr(69);
$frame[1] = chr(2);
$frame[3] = chr(8);
$frame[60] = chr(1);
$frame = substr_replace($frame, 'em0', 4, 3);
$emitted = [];
$ignoring = new FilterLogWorker(static function (string $line) use (&$emitted): bool { $emitted[] = $line; return true; }, true);
$ignoring->consume($frame, 72, 1);
$check($emitted === [] && array_sum($ignoring->counts()) === 0, 'an ignored IP option frame is neither emitted nor counted');
$logging = new FilterLogWorker(static function (string $line) use (&$emitted): bool { $emitted[] = $line; return true; });
$logging->consume($frame, 72, 1);
$check(array_sum($logging->counts()) === 1, 'the same frame is processed when IP option logging is on');

// Firewall log: Clear log and Reset log files reach filter.log.
$logs = $dir . '/var-log';
mkdir($logs);
$store = new ConfigurationStore(mkdir($dir . '/conf', 0700) ? $dir . '/conf' : $dir);
$store->initialize();
$catalog = new LogCatalog($logs, $logs . '/dmesg.boot');
file_put_contents($catalog->firewall->file, "entry\n");
file_put_contents($catalog->firewall->file . '.0', "old\n");
file_put_contents($logs . '/messages', "entry\n");
$check(in_array('firewall', $catalog->clearableIds(), true) && !in_array('boot', $catalog->clearableIds(), true), 'the firewall log is clearable');
$result = ClearLogForm::Clear->execute($store, ['log' => 'firewall'], static fn(DOMDocument $d): null => null, $catalog);
$check($result['cleared'] === 1 && filesize($catalog->firewall->file) === 0 && !is_file($catalog->firewall->file . '.0') && filesize($logs . '/messages') > 0, 'clear firewall log');
file_put_contents($catalog->firewall->file, "entry\n");
$result = ClearLogForm::Reset->execute($store, [], static fn(DOMDocument $d): null => null, $catalog);
$check($result['cleared'] === 2 && filesize($catalog->firewall->file) === 0 && filesize($logs . '/messages') === 0, 'reset log files includes the firewall log: ' . json_encode($result) . filesize($catalog->firewall->file) . '/' . filesize($logs . '/messages'));

// Packages log page: the packages that declare a log, the first by default, the log below /var/log only.
$prefix = $dir . '/usr-local';
mkdir($prefix . '/share/FreeSense/web-packages', 0700, true);
$manifest = static fn(string $id, array $extra): string => json_encode(['id' => $id, 'title' => ucfirst($id), 'provider' => 'FreeSense\\Packages\\Demo\\Page',
	'pageGrant' => 'page-' . $id, 'area' => 'packages.' . $id, 'operations' => new stdClass()] + $extra, JSON_THROW_ON_ERROR);
file_put_contents($prefix . '/share/FreeSense/web-packages/alpha.json', $manifest('alpha', ['logs' => ['label' => 'Alpha', 'file' => 'alpha.log']]));
file_put_contents($prefix . '/share/FreeSense/web-packages/beta.json', $manifest('beta', ['logs' => ['label' => 'Beta', 'file' => 'beta.log']]));
file_put_contents($prefix . '/share/FreeSense/web-packages/plain.json', $manifest('plain', []));
file_put_contents($prefix . '/share/FreeSense/web-packages/evil.json', $manifest('evil', ['logs' => ['label' => 'Evil', 'file' => 'auth.log']]));
file_put_contents($prefix . '/share/FreeSense/web-packages/slash.json', $manifest('slash', ['logs' => ['label' => 'Slash', 'file' => '../etc/master.passwd']]));
file_put_contents($logs . '/alpha.log', "Dec  4 10:00:01 fw alphad[1]: alpha started\nDec  4 10:00:02 fw alphad[1]: alpha ready\n");
file_put_contents($logs . '/beta.log', "Dec  4 10:00:03 fw betad[2]: beta started\n");
$page = new PackageLogPage($prefix, $logs);
$answer = $page->read($store, $store->document(), PackageLogPage::PAGE, [])->jsonBody()['data'];
$check(array_column($answer['packages'], 'id') === ['alpha', 'beta'] && $answer['log']['id'] === 'alpha' && $answer['count'] === 2, 'first package log by default, refused manifests left out');
$answer = $page->read($store, $store->document(), PackageLogPage::PAGE, ['pkg' => 'beta', 'message' => 'started'])->jsonBody()['data'];
$check($answer['log']['id'] === 'beta' && $answer['count'] === 1 && $answer['log']['clearable'] === false, 'named package log with a filter');
$check($page->read($store, $store->document(), PackageLogPage::PAGE, ['pkg' => 'evil'])->packet()['status'] === 422, 'a package without a log is a 422');
$none = (new PackageLogPage($dir . '/nowhere', $logs))->read($store, $store->document(), PackageLogPage::PAGE, [])->jsonBody()['data'];
$check($none['packages'] === [] && $none['log'] === null, 'no package log is an empty answer');

// Configuration history: author and description of each change, shown for the current and the previous configurations.
$a = ConfigurationStore::INITIAL_XML;
$b = str_replace('<interfaces/>', '<interfaces/><gifs/>', $a);
$c = str_replace('<interfaces/>', '<interfaces/><gres/>', $a);
ChangeAttribution::begin("admin@192.0.2.7\n", 'Save log policy');
$store->save($b);
ChangeAttribution::begin('operator@192.0.2.8', ChangeAttribution::sentence('saveFirewallRule'));
$store->save($c);
ChangeAttribution::end();
$index = $store->backupIndex();
$notes = (array)$index['notes'];
$check($index['currentNote'] === ['user' => 'operator@192.0.2.8', 'description' => 'Save firewall rule'], 'current change is attributed');
$check(array_values($notes) === [['user' => 'admin@192.0.2.7', 'description' => 'Save log policy']], 'the previous change keeps its author: ' . json_encode($notes));
$store->save($a);
$check($store->backupIndex()['currentNote'] === null, 'a change without a known author records none');
$check(ChangeAttribution::sentence('saveLogPolicy') === 'Save log policy' && ChangeAttribution::clean("a\0b", str_repeat('é', 400))['description'] === str_repeat('é', 160)
	&& !ChangeAttribution::valid(['user' => "x\n", 'description' => 'y']), 'attribution text rules');

// Boot reconciliation: the includes are written without a signal, the format becomes a syslogd option.
$files = new LocalLogFiles($catalog, $dir . '/syslog.conf', $dir . '/newsyslog.conf', static function (string $verb): void { throw new RuntimeException('signalled'); });
$formatted = ConfigurationDocument::parse('<freesense format="2.0"><syslog><format>rfc5424</format></syslog></freesense>');
$check($files->rcFlags() === [] && $files->write($formatted) === 'restart' && $files->rcFlags() === ['-O', 'rfc5424'] && $files->write($formatted) === null, 'boot write and rc flags');
$sent = [];
$running = new LocalLogFiles($catalog, $dir . '/syslog2.conf', $dir . '/newsyslog2.conf', static function (string $verb) use (&$sent): void { $sent[] = $verb; });
$check($running->apply($formatted) === true && $sent === ['restart'], 'reconcile on a running system signals syslogd');

// The settings page form and the policy form share one contract.
$schema = (new LogPolicyForm())->schema();
$check(array_keys($schema['fields']) === ['revision', 'default_log_level', 'format', 'disablelocallogging', 'logbogons', 'logprivatenets', 'loglinklocal4',
	'logipoptions', 'lognginx', 'logconfigchanges'], 'policy form fields');
echo "ok\n";
