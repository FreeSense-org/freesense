<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\UrlAlias;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Http\Firewall\AliasOverviewPage;
use FreeSense\Http\NavigationDefinition;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\System\CpuLoadPage;
use FreeSense\System\Logs\LocalLogFiles;
use FreeSense\System\Logs\LogCatalog;
use FreeSense\System\SystemStatus;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';

/* The greyed tab stubs of the pinned pages that are now pages: Aliases > All, System Logs > Wireless, Graphs > Traffic and CPU Load,
 * and the local attribution helper the console screens use. Synthetic data only. */
$check = static function (bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException($what);
};
$dir = sys_get_temp_dir() . '/fs-stubs-parity-' . bin2hex(random_bytes(4));
mkdir($dir, 0700);
register_shutdown_function(static function () use ($dir): void {
	foreach (glob($dir . '/*') ?: [] as $entry) {
		is_dir($entry) ? @rmdir($entry) : @unlink($entry);
	}
	@rmdir($dir);
});

// CPU Load: the page reads one sample of the shared CPU meter; the first has nothing to compare with.
$facts = new FakeSystemFacts(['kern.ostype' => 'FreeBSD', 'kern.boottime' => ['sec' => 1700000000, 'usec' => 104], 'kern.cp_times' => [80, 0, 10, 10, 900, 40, 0, 10, 0, 950]]);
$status = new SystemStatus($dir . '/run', $dir, $facts);
$first = $status->cpu(1700007200);
$check($first['usage'] === null && $first['cores'] === [], 'The first CPU sample is empty, not zero.');
$facts->values['kern.cp_times'] = [110, 0, 20, 20, 950, 50, 0, 20, 0, 1030];
$second = $status->cpu(1700007205);
$check($second['usage'] === 35.0 && $second['cores'] === [50.0, 20.0] && $second['user'] === 20.0, 'The CPU sample gives the total and the cores.');
$check($status->live(1700007205)['cpu']['usage'] === 35.0, 'The live reading uses the same sample.');
$data = (new CpuLoadPage(new SystemStatus($dir . '/run2', $dir, $facts)))->read(new ConfigurationStore($dir), new DOMDocument(), CpuLoadPage::PAGE)->packet();
$check($data['status'] === 200 && array_keys($data['body']['data']) === ['usage', 'user', 'system', 'interrupt', 'cores', 'time']
	&& $data['body']['data']['usage'] === null && $data['body']['data']['cores'] === 0, 'The page answers with one sample.');
$page = array_values(array_filter(PageCatalog::standard()->pages, static fn($page): bool => $page->id === 'status-cpu-load'))[0] ?? null;
$check($page !== null && $page->path === '/status/cpu-load' && $page->readGrant === ApiPermission::CpuLoad && $page->tabGroup === 'status-graphs'
	&& $page->module === '/assets/status/cpu-load.js' && is_file(dirname(__DIR__) . '/src/usr/local/www' . $page->module), 'The CPU Load page is registered with its module.');
$check(ApiPermission::CpuLoad->permits(['page-status-cpuload'], ['status:read']) && !ApiPermission::CpuLoad->permits(['page-status-interfaces'], ['status:read'])
	&& !ApiPermission::CpuLoad->permits(['page-status-cpuload'], ['firewall:read']), 'Its grant is the pinned page-status-cpuload of the status area.');
$check(in_array('page-status-cpuload', PrivilegeCatalog::standard()->ids(), true), 'The privilege is offered in the user manager.');

// Aliases > All: the three lists in one read only table, each row naming the tab that edits it.
mkdir($dir . '/aliases', 0700);
$store = new ConfigurationStore($dir . '/aliases');
$store->initialize();
$store->save('<freesense format="2.0"><interfaces/><aliases/></freesense>');
$store->editDocument(static function (DOMDocument $document): void {
	AliasCatalog::Addresses->put($document, AliasCatalog::Addresses->draft($document)['revision'], 'Servers', ['192.0.2.10', '192.0.2.11'], 'Lab servers');
	AliasCatalog::Ports->put($document, AliasCatalog::Ports->draft($document)['revision'], 'Web', ['80', '443']);
	UrlAliases::put($document, null, UrlAlias::of('Feeds', 'url', ['https://lists.example.org/a.txt'], null, ['198.51.100.1']));
	AliasCatalog::Addresses->put($document, AliasCatalog::Addresses->draft($document)['revision'], 'Big', array_map(static fn(int $n): string => '203.0.113.' . $n, range(1, 20)));
});
$rows = (new AliasOverviewPage())->read($store, $store->document(), AliasOverviewPage::PAGE)->packet()['body']['data']['aliases'];
$byName = array_column($rows, null, 'name');
$check(array_column($rows, 'name') === ['Big', 'Feeds', 'Servers', 'Web'], 'The aliases of every list, in natural order.');
$check($byName['Servers']['type'] === 'Address' && $byName['Servers']['path'] === '/firewall/aliases' && $byName['Servers']['descr'] === 'Lab servers'
	&& $byName['Servers']['values'] === ['192.0.2.10', '192.0.2.11'] && $byName['Servers']['count'] === 2, 'An address alias links to the IP tab.');
$check($byName['Web']['type'] === 'Port' && $byName['Web']['path'] === '/firewall/aliases/ports', 'A port alias links to the Ports tab.');
$check($byName['Feeds']['type'] === 'URL (IPs)' && $byName['Feeds']['values'] === ['https://lists.example.org/a.txt'] && $byName['Feeds']['path'] === '/firewall/aliases/urls',
	'A URL alias lists its URLs and links to the URLs tab.');
$check(count($byName['Big']['values']) === AliasOverviewPage::VALUES && $byName['Big']['count'] === 20, 'A long alias is cut, its count stays whole.');
$check(is_file(dirname(__DIR__) . '/src/usr/local/www/assets/firewall/aliases-all.js'), 'The All aliases module is installed.');

// System Logs > Wireless: the log of hostapd and wpa_supplicant, written by the stock syslogd like the other generated logs.
$catalog = new LogCatalog('/var/log');
$wireless = $catalog->find('wireless');
$check($wireless !== null && $wireless->file === '/var/log/wireless.log' && $wireless->settings === 'wireless_settings' && $wireless->rotates && $wireless->clearable,
	'The wireless log is in the catalogue.');
$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
$files = new LocalLogFiles($catalog, $dir . '/syslog.conf', $dir . '/newsyslog.conf', static function (string $mode): void {});
$check(str_contains($files->renderSyslog($doc), "!hostapd,wpa_supplicant\n*.*\t\t/var/log/wireless.log\n"), 'syslogd writes wireless.log for the access point daemons.');
$check(str_contains($files->renderRotation($doc), '/var/log/wireless.log'), 'The wireless log is rotated.');
$check(in_array('wireless', $catalog->clearableIds(), true), 'Clear log accepts the wireless log.');

// The tab strips: no greyed entry is left that a pinned page has a counterpart for (Router Advertisement keeps its LAN-only strip).
$tabs = NavigationDefinition::standard()->tabs(['aliases' => true, 'systemLogs' => true], new class implements FreeSense\Http\MenuFacts {
	public function holds(string $condition): bool { return false; }
	public function interfaces(): array { return []; }
}, array_map(static fn($page): array => ['id' => $page->id, 'path' => $page->path, 'title' => $page->title, 'allowed' => ['read' => true, 'edit' => false]],
	PageCatalog::standard()->pages));
$check(array_column($tabs['firewall-aliases']['items'], 'label') === ['IP', 'Ports', 'URLs', 'All'] && $tabs['firewall-aliases']['items'][3]['path'] === '/firewall/aliases/all',
	'The aliases strip ends with All.');
$check(array_column($tabs['status-graphs']['items'], 'path') === ['/status/traffic-graph', '/status/cpu-load'], 'The graphs strip has both pages.');
$check(array_column($tabs['status-logs-sub-system']['items'], 'path')[4] === '/status/logs/system?log=wireless', 'The system log strip has the wireless log.');

// Local attribution of one action: set for the action, restored afterwards, also when it fails.
ChangeAttribution::begin('outer@console', 'Outer action');
$inside = ChangeAttribution::asLocal('console', 'Inner action', static fn(): ?array => ChangeAttribution::current());
$check(preg_match('/\A[A-Za-z0-9._-]+@console\z/', $inside['user']) === 1 && $inside['description'] === 'Inner action', 'The action carries the console login.');
$check(ChangeAttribution::current() === ['user' => 'outer@console', 'description' => 'Outer action'], 'The outer attribution is restored.');
try {
	ChangeAttribution::asLocal('console', 'Failing', static fn() => throw new RuntimeException('failed'));
} catch (RuntimeException) {
}
$check(ChangeAttribution::current()['description'] === 'Outer action', 'A failing action restores the attribution too.');
ChangeAttribution::end();
echo "Greyed stub parity: CPU load, all aliases, wireless log, tab strips and local attribution checked.\n";
