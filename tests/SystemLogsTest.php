<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\Logs\SystemLogPage;
use FreeSense\System\Logs\LocalLogFiles;
use FreeSense\System\Logs\LogCatalog;
use FreeSense\System\Logs\LogClearer;
use FreeSense\System\Logs\LogFilter;
use FreeSense\System\Logs\LogOverrides;
use FreeSense\System\Logs\LogPolicy;
use FreeSense\System\Logs\LogPreferences;
use FreeSense\System\Logs\LogReader;
use FreeSense\System\Logs\SyslogLine;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$check = static function (bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException($what);
};
$dir = sys_get_temp_dir() . '/fs-syslogs-' . bin2hex(random_bytes(4));
mkdir($dir);
register_shutdown_function(static function () use ($dir): void {
	foreach (glob($dir . '/*') ?: [] as $file) @unlink($file);
	@rmdir($dir);
});
$document = static fn(string $syslog = ''): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname><domain>home.arpa</domain></system>'
	. ($syslog === '' ? '' : '<syslog>' . $syslog . '</syslog>') . '</freesense>');

// Line parsing: RFC 3164, RFC 5424 and a line that is neither.
$entry = SyslogLine::parse('Dec  4 10:11:12 fw sshd[123]: Failed password for root');
$check($entry['time'] === 'Dec  4 10:11:12' && $entry['process'] === 'sshd' && $entry['pid'] === '123' && $entry['message'] === 'Failed password for root', 'RFC 3164 line');
$entry = SyslogLine::parse('some text without a header');
$check($entry['message'] === 'some text without a header', 'a plain line is the message');
$check(SyslogLine::severity('link state error on em0') === 'error', 'error severity');

// Reading: newest first, limit, filters and exclusion.
$catalog = new LogCatalog($dir, $dir . '/dmesg.boot');
$system = $catalog->find('system');
$check($system !== null && $catalog->find('nope') === null, 'catalogue lookup');
$check((new LogReader())->read($system, 10, true, false, LogFilter::none())['exists'] === false, 'a missing log reports it does not exist');
$lines = [];
for ($i = 1; $i <= 6; $i++) $lines[] = sprintf('Dec  4 10:00:%02d fw %s[%d]: message %d', $i, $i % 2 ? 'dhcpd' : 'sshd', 100 + $i, $i);
file_put_contents($system->file, implode("\n", $lines) . "\n");
$read = (new LogReader())->read($system, 3, true, false, LogFilter::none());
$check($read['count'] === 3 && $read['rows'][0]['message'] === 'message 6' && $read['rows'][2]['message'] === 'message 4', 'newest first with a limit');
$read = (new LogReader())->read($system, 3, false, false, LogFilter::none());
$check($read['rows'][0]['message'] === 'message 4' && $read['rows'][2]['message'] === 'message 6', 'oldest first with a limit');
$read = (new LogReader())->read($system, 10, true, false, LogFilter::from(['process' => 'sshd']));
$check($read['count'] === 3, 'process filter');
$read = (new LogReader())->read($system, 10, true, false, LogFilter::from(['process' => '!sshd']));
$check($read['count'] === 3 && $read['rows'][0]['process'] === 'dhcpd', 'excluding filter');
$read = (new LogReader())->read($system, 10, true, true, LogFilter::from(['expression' => 'message [15]']));
$check($read['raw'] && $read['count'] === 2 && str_contains($read['lines'][0], 'message 5'), 'raw view with an expression');
$refused = false;
try { LogFilter::from(['message' => '(']); } catch (InvalidArgumentException) { $refused = true; }
$check($refused, 'a pattern that does not compile is refused');
$refused = false;
try { LogFilter::from(['message' => str_repeat('a', 129)]); } catch (InvalidArgumentException) { $refused = true; }
$check($refused, 'a long pattern is refused');
$link = $dir . '/linked';
if (@symlink($system->file, $link)) {
	$check((new LogReader())->read(new FreeSense\System\Logs\LogDefinition('x', 'X', $link, 'x_settings', 'System'), 5, true, false, LogFilter::none())['exists'] === false, 'a link is never read');
}

// Log policy: 1.2 semantics (inverse nolog elements, logconfigchanges = disabled).
$doc = $document();
$draft = LogPolicy::draft($doc);
$check($draft['logbogons'] && $draft['logconfigchanges'] && !$draft['disablelocallogging'] && $draft['format'] === 'rfc3164', 'defaults');
$saved = LogPolicy::save($doc, ['revision' => $draft['revision'], 'default_log_level' => 'warning', 'format' => 'rfc5424', 'disablelocallogging' => true,
	'logbogons' => false, 'logprivatenets' => true, 'loglinklocal4' => true, 'logipoptions' => true, 'lognginx' => true, 'logconfigchanges' => false]);
$xml = $doc->saveXML();
$check(str_contains($xml, '<nologbogons/>') && str_contains($xml, '<logconfigchanges>disabled</logconfigchanges>') && str_contains($xml, '<disablelocallogging/>')
	&& str_contains($xml, '<format>rfc5424</format>'), 'saved elements');
$check(!$saved['logbogons'] && !$saved['logconfigchanges'] && !LogPolicy::logsConfigChanges($doc), 'saved draft');
$stale = false;
try { LogPolicy::save($doc, ['revision' => $draft['revision']] + $saved); } catch (DomainException) { $stale = true; }
$check($stale, 'a stale revision is a conflict');
$bad = false;
try { LogPolicy::validate(['default_log_level' => 'loud'] + $saved); } catch (InvalidArgumentException) { $bad = true; }
$check($bad, 'unknown level refused');

// Per-log overrides.
$doc = $document();
$over = LogOverrides::draft($doc, 'dhcpd_settings');
$out = LogOverrides::save($doc, 'dhcpd_settings', true, ['revision' => $over['revision'], 'cronorder' => 'forward', 'format' => 'raw', 'nentries' => 50,
	'logfilesize' => 200000, 'rotatecount' => 3]);
$check($out['nentries'] === 50 && $out['logfilesize'] === 200000, 'override saved');
$dhcp = $catalog->find('dhcp');
$prefs = LogPreferences::forLog($doc, $dhcp);
$check($prefs['limit'] === 50 && $prefs['newestFirst'] === false && $prefs['raw'] === true, 'preferences follow the override');
$refused = false;
try { LogOverrides::save($doc, 'dhcpd_settings', true, ['revision' => $out['revision'], 'cronorder' => 'forward', 'format' => 'raw', 'nentries' => 3]); } catch (InvalidArgumentException) { $refused = true; }
$check($refused, 'too few entries refused');

// Generated syslog and newsyslog includes.
$files = new LocalLogFiles($catalog, $dir . '/syslog.conf', $dir . '/newsyslog.conf', static function (string $verb) use (&$verbs): void { $verbs[] = $verb; });
$syslog = $files->renderSyslog($doc);
$check(str_contains($syslog, $dhcp->file) && str_contains($syslog, '*.*') && str_ends_with($syslog, "!*\n"), 'syslog include names the log');
$rotation = $files->renderRotation($doc);
$check(str_contains($rotation, $dhcp->file . "\troot:wheel\t600 3 195 *"), 'newsyslog entry uses the override');
$off = $document('<disablelocallogging/>');
$check(!str_contains($files->renderSyslog($off), $dhcp->file), 'local logging off writes no log');
$verbs = [];
$check($files->apply($doc) === true && $verbs === ['reload'] && is_file($dir . '/syslog.conf'), 'apply writes and reloads');
$verbs = [];
$check($files->apply($doc) === false && $verbs === [], 'an unchanged include is not reloaded');
$changed = $document('<format>rfc5424</format>');
$verbs = [];
$files->apply($changed);
$check($verbs === ['restart'], 'a format change restarts syslogd');
$attempts = [];
$retry = new LocalLogFiles($catalog, $dir . '/syslog.conf', $dir . '/newsyslog.conf', static function (string $verb) use (&$attempts): void {
	$attempts[] = $verb;
	if (count($attempts) === 1) throw new RuntimeException('syslogd unavailable');
});
try {
	$retry->apply($doc);
} catch (RuntimeException $error) {
	$check($error->getMessage() === 'syslogd unavailable', 'Unexpected reload failure');
}
$check($retry->apply($doc) && $attempts === ['restart', 'restart'] && !$retry->apply($doc), 'A failed restart is retried once on identical input.');


// Clear log removes the file content and rotated generations only.
file_put_contents($system->file . '.0', "old\n");
file_put_contents($dir . '/messagesX.0', "keep\n");
$check((new LogClearer())->clear($system) === true && filesize($system->file) === 0 && !is_file($system->file . '.0') && is_file($dir . '/messagesX.0'), 'clear log');
$check((new LogClearer())->clearAll($catalog) >= 1, 'clear all');

// The page reader answers with the log, the catalogue and the settings.
$page = new SystemLogPage($catalog, new LogReader());
file_put_contents($system->file, implode("\n", $lines) . "\n");
$response = $page->read(new FreeSense\Config\ConfigurationStore($dir), $document(), SystemLogPage::PAGE, ['log' => 'system', 'limit' => '2']);
$body = $response->jsonBody()['data'] ?? [];
$check($response->packet()['status'] === 200 && count($body['rows']) === 2 && count($body['logs']) === count($catalog->all()) && $body['log']['id'] === 'system', 'page read');
$response = $page->read(new FreeSense\Config\ConfigurationStore($dir), $document(), SystemLogPage::PAGE, ['log' => 'nope']);
$check($response->packet()['status'] === 422, 'unknown log is a 422');
$response = $page->read(new FreeSense\Config\ConfigurationStore($dir), $document(), SystemLogPage::PAGE, ['log' => 'system', 'message' => '(']);
$check($response->packet()['status'] === 422, 'bad filter is a 422');
echo "ok\n";
