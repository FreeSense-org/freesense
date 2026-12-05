<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\DocumentMenuFacts;
use FreeSense\Http\MenuCatalog;
use FreeSense\Http\MenuFacts;
use FreeSense\Http\NavigationDefinition;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\TabGroups;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function navCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** Facts with fixed interfaces (id, label and the addressing the generators filter on). */
final class FakeTabFacts implements MenuFacts {
	/** @param list<array<string,mixed>> $interfaces @param list<string> $holds */
	public function __construct(private array $interfaces, private array $holds = ['dhcp-enabled', 'dhcpv6-enabled']) {}

	public function holds(string $condition): bool {
		return in_array($condition, $this->holds, true);
	}

	public function interfaces(): array {
		return $this->interfaces;
	}
}

function tabLabels(array $tabs, string $group): array {
	return array_column($tabs[$group]['items'] ?? [], 'label');
}

$definition = NavigationDefinition::standard();
$known = static fn(string $path): bool => PageCatalog::standard()->match($path) !== null || FreeSense\Http\ManagementRoute::resolve($path) !== null;
$pageIds = array_map(static fn($page): string => $page->id, PageCatalog::standard()->pages);

// The shipped definition: the old tab groups with their members in the old order.
navCheck(count($definition->tabGroups) === 36, 'The definition holds the 36 tab groups of the pinned pages that need a strip.');
$wan = ['id' => 'wan', 'label' => 'WAN', 'ipv4' => 'dhcp', 'prefix4' => 0, 'ipv6' => 'none', 'wireless' => false];
$lan = ['id' => 'lan', 'label' => 'Office LAN', 'ipv4' => 'static', 'prefix4' => 24, 'ipv6' => 'track6', 'wireless' => false];
$opt = ['id' => 'opt1', 'label' => 'Guests', 'ipv4' => 'static', 'prefix4' => 31, 'ipv6' => 'static', 'wireless' => true];
$facts = new FakeTabFacts([$wan, $lan, $opt]);
$installed = [
	['id'=>'fleet-groups','title'=>'Fleet groups','path'=>'/system/fleet/groups','menu'=>'System','tab'=>['group'=>'fleet','label'=>'Groups','order'=>2]],
	['id'=>'fleet-dashboard','title'=>'Fleet','path'=>'/status/fleet','menu'=>'Status','tab'=>['group'=>'fleet','label'=>'Dashboard','order'=>1]]
];
navCheck(tabLabels($definition->navigation([], $facts, [], $installed)['tabs'], 'package-fleet') === ['Dashboard','Groups'],
	'Installed package tabs follow the descriptor order across menu sections.');
navCheck(tabLabels($definition->navigation([], $facts, [], [$installed[0]])['tabs'], 'package-fleet') === ['Groups'],
	'Package tab navigation must use only registrations supplied for this identity.');
$all = [];
foreach (PageCatalog::standard()->pages as $page) {
	$all[] = ['id' => $page->id, 'path' => $page->path, 'title' => $page->title, 'allowed' => ['read' => true, 'edit' => false]];
}
$flags = [];
foreach (['gateways', 'staticRoutes', 'gatewayGroups', 'userManager', 'groupManager', 'ownPassword', 'allApiKeys', 'ownApiKeys', 'packages', 'nicSettings',
	'interfaceGroups', 'aliases', 'portForwards', 'oneToOne', 'nat', 'npt', 'firewall', 'configurationHistory', 'states', 'sourceTracking', 'resetStates',
	'firewallLogs', 'liveFirewallLogs', 'firewallLogSummary', 'logDisplay', 'gatewayStatus', 'gatewayGroupStatus', 'resolver', 'dnsAccessLists',
	'dnsAdvanced', 'dhcp', 'dhcpSettings', 'routerAdvertisement', 'wirelessStatus'] as $flag) {
	$flags[$flag] = true;
}
$tabs = $definition->tabs($flags, $facts, $all);

navCheck(tabLabels($tabs, 'system-advanced') === ['Admin Access', 'Firewall & NAT', 'Networking', 'Performance', 'Miscellaneous', 'System Tunables', 'Notifications'],
	'System > Advanced shows its seven pages in the old order.');
navCheck(tabLabels($tabs, 'system-routing') === ['Gateways', 'Static Routes', 'Gateway Groups'], 'Routing tabs.');
navCheck(tabLabels($tabs, 'system-usermanager') === ['Users', 'Groups', 'Settings', 'Change password', 'Authentication Servers', 'Two-Factor'], 'User Manager tabs keep the old members, then Two-Factor.');
navCheck(tabLabels($tabs, 'interfaces')[0] === 'Interface Assignments' && count($tabs['interfaces']['items']) === 12, 'Interfaces: twelve members.');
navCheck(tabLabels($tabs, 'firewall-aliases') === ['IP', 'Ports', 'URLs', 'All']
	&& tabLabels($tabs, 'firewall-nat') === ['Port Forward', '1:1', 'Outbound', 'NPt'], 'Aliases and NAT.');
navCheck(tabLabels($tabs, 'services-dnsresolver') === ['General Settings', 'Host Overrides', 'Domain Overrides', 'Access Lists', 'Advanced Settings'], 'Resolver tabs.');
navCheck($tabs['status-logs-sub-filter']['parent'] === 'status-logs' && !isset($tabs['status-logs']['parent']), 'Second-level log strips name their parent.');

// Every member of the shipped definition is ported: a path, a page, never a greyed entry.
$byLabel = array_column($tabs['firewall-aliases']['items'], null, 'label');
navCheck($byLabel['IP']['ported'] === true && $byLabel['IP']['path'] === '/firewall/aliases' && $byLabel['All']['ported'] === true
	&& $byLabel['All']['path'] === '/firewall/aliases/all', 'The All aliases tab opens its page.');
foreach ($tabs as $groupId => $group) {
	// Router Advertisement is offered on the LAN and on tracking interfaces only (RouterAdvertisement::offeredRoles), so its other interface tabs stay greyed.
	if ($groupId === 'services-radvd-interfaces') {
		continue;
	}
	foreach ($group['items'] as $item) {
		navCheck(($item['ported'] ?? false) === true, "$groupId: the tab {$item['label']} is greyed.");
	}
}
navCheck(tabLabels($tabs, 'status-graphs') === ['Traffic', 'CPU Load'] && array_column($tabs['status-graphs']['items'], 'path') === ['/status/traffic-graph', '/status/cpu-load'],
	'Status graphs: Traffic and CPU Load.');
$logTabs = $definition->tabs(['systemLogs' => true], $facts, $all);
navCheck(tabLabels($logTabs, 'status-logs-sub-system') === ['General', 'Gateways', 'Routing', 'DNS Resolver', 'Wireless', 'GUI Service', 'OS Boot']
	&& $logTabs['status-logs-sub-system']['items'][4]['path'] === '/status/logs/system?log=wireless', 'The System Logs strip has its Wireless log.');
navCheck($tabs['system-advanced']['items'][0]['path'] === '/system/advanced/admin', 'A page tab takes the path of its registered page.');
navCheck(array_column($tabs['status-logs']['items'], null, 'label')['Firewall']['related'] === ['/status/logs/firewall/live', '/status/logs/firewall/summary'], 'A tab lists the pages it stays active on.');

// Permissions filter the tabs: a path tab needs its grant, a page tab needs the page in the identity's catalogue.
$some = $definition->tabs(['gateways' => true], $facts, [$all[0]]);
navCheck(tabLabels($some, 'system-routing') === ['Gateways'], 'Tabs the identity may not open are removed.');
navCheck(!isset($some['system-advanced']) || tabLabels($some, 'system-advanced') === [], 'A group without any tab for the identity is dropped or empty.');
$none = $definition->tabs([], $facts, []);
navCheck(!isset($none['system-routing']) && !isset($none['firewall-shaper']) && !isset($none['firewall-aliases']) && !isset($none['system-bootenv']), 'Without grants no group is left.');

// Generated groups: one tab per interface, filtered by what the page lists.
navCheck(tabLabels($tabs, 'firewall-rules-interfaces') === ['Floating', 'WAN', 'Office LAN', 'Guests'], 'Firewall rules: Floating, then every interface.');
navCheck($tabs['firewall-rules-interfaces']['items'][2]['path'] === '/firewall?if=lan', 'A rules tab opens the rules of one interface.');
navCheck(tabLabels($tabs, 'services-dhcp-interfaces') === ['Settings', 'Office LAN'], 'DHCP: Settings, then the static IPv4 interfaces with a prefix below /31.');
navCheck($tabs['services-dhcp-interfaces']['items'][1]['path'] === '/services/dhcp/lan'
	&& $tabs['services-dhcp-interfaces']['items'][1]['ported'] === true, 'The LAN DHCP page is linked.');
navCheck(!isset($tabs['services-dhcpv6-interfaces']), 'DHCPv6: the pages draw their own interface strip, no shell strip (and no greyed entry) is declared.');
navCheck(tabLabels($tabs, 'services-radvd-interfaces') === ['WAN', 'Office LAN', 'Guests'] && $tabs['services-radvd-interfaces']['items'][0]['ported'] === false
	&& $tabs['services-radvd-interfaces']['items'][1]['path'] === '/services/router-advertisement/lan', 'Router Advertisement: static, track6 or none; only LAN has a page.');
navCheck(tabLabels($tabs, 'status-wireless-interfaces') === ['Guests'], 'Wireless status: wireless interfaces only.');
navCheck($tabs['status-wireless-interfaces']['items'][0]['path'] === '/status/wireless?if=opt1' && $tabs['status-wireless-interfaces']['items'][0]['ported'] === true,
	'A wireless status tab opens the status of its interface.');
navCheck(!isset($definition->tabs([], $facts, $all)['status-wireless-interfaces']), 'Without the grant the wireless status strip is dropped.');
$off = $definition->tabs($flags, new FakeTabFacts([$wan, $lan], []), $all);
navCheck(!isset($off['services-dhcp-interfaces']), 'The DHCP strip follows its condition.');

// The configuration supplies the facts the generators read.
$document = new DOMDocument();
$document->loadXML('<freesense><interfaces><wan><if>em0</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6></wan>'
	. '<lan><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><ipaddrv6>fe80::1</ipaddrv6></lan>'
	. '<opt1><if>wlan0</if><ipaddr>10.0.0.1</ipaddr><subnet>31</subnet><ipaddrv6>2001:db8::1</ipaddrv6><wireless/></opt1></interfaces></freesense>');
[$fromWan, $fromLan, $fromOpt] = (new DocumentMenuFacts($document))->interfaces();
navCheck($fromWan['ipv4'] === 'dhcp' && $fromWan['ipv6'] === 'dhcp6' && $fromWan['wireless'] === false, 'DHCP addressing is reported by keyword.');
navCheck($fromLan['ipv4'] === 'static' && $fromLan['prefix4'] === 24 && $fromLan['ipv6'] === 'fe80::1', 'A link-local IPv6 address is not a static address.');
navCheck($fromOpt['ipv6'] === 'static' && $fromOpt['prefix4'] === 31 && $fromOpt['wireless'] === true, 'Static IPv6 and wireless are read from the configuration.');

// The browser fixtures resolve the exported groups (tests/web/menu_fixture.py): the export must match the definition.
$export = json_encode($definition->tabGroups, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "
";
navCheck(@file_get_contents(__DIR__ . '/web/tab-groups.json') === $export, 'tests/web/tab-groups.json is stale: regenerate it from NavigationDefinition::standard()->tabGroups.');

// Payload: one object with the menu and the tab groups, JSON clean.
$payload = $definition->navigation($flags, $facts, $all);
navCheck(array_keys($payload) === ['menu', 'tabs'] && $payload['menu'] === MenuCatalog::standard()->navigation($flags, $facts, $all), 'The payload carries the menu and the tabs.');
navCheck(is_string(json_encode($payload, JSON_THROW_ON_ERROR)), 'The payload must encode as JSON.');

// Every registered page that names a tab group names a declared one, and that group lists the page.
foreach (PageCatalog::standard()->pages as $page) {
	if ($page->tabGroup === null) {
		continue;
	}
	navCheck(isset($definition->tabGroups[$page->tabGroup]), "{$page->id}: unknown tab group {$page->tabGroup}.");
	$listed = array_filter($definition->tabGroups[$page->tabGroup]['items'], static fn(array $item): bool => ($item['pageId'] ?? null) === $page->id
		|| explode('?', (string)($item['path'] ?? ''))[0] === $page->path);
	// A generated strip has one tab per interface: its template opens the page.
	$template = $definition->tabGroups[$page->tabGroup]['template'] ?? null;
	if ($listed === [] && is_string($template) && explode('?', $template)[0] === $page->path) {
		continue;
	}
	navCheck($listed !== [], "{$page->id}: its tab group {$page->tabGroup} must list it.");
}
foreach (['system-advanced-admin', 'system-advanced-firewall', 'system-advanced-network', 'system-advanced-performance', 'system-advanced-misc', 'system-advanced-tunables',
	'system-advanced-notifications'] as $id) {
	navCheck(array_values(array_filter(PageCatalog::standard()->pages, static fn($page): bool => $page->id === $id))[0]
		->tabGroup === 'system-advanced', "$id belongs to System > Advanced.");
}

// The validator rejects every target that is neither a registered page, a served path with a grant, nor declared not ported.
$menu = MenuCatalog::standard();
$build = static fn(array $items, array $extra = []): NavigationDefinition =>
	new NavigationDefinition($menu, [['id' => 'x', 'label' => 'X', 'items' => $items] + $extra], $pageIds, $known);
$rejects = static function (callable $make, string $why): void {
	try {
		$make();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException("The validator accepted: $why.");
};
$build([['label' => 'Fine', 'path' => '/firewall/aliases', 'grant' => 'aliases'], ['label' => 'Later', 'notPorted' => true], ['label' => 'Page', 'pageId' => 'general-setup']]);
// An entry declared not ported yet stays in its strip, greyed with a hint and without a path.
$later = $build([['label' => 'Fine', 'path' => '/firewall/aliases', 'grant' => 'aliases'], ['label' => 'Later', 'notPorted' => true]])->tabs(['aliases' => true], $facts, []);
navCheck($later['x']['items'][1]['ported'] === false && $later['x']['items'][1]['path'] === null && $later['x']['items'][1]['hint'] === MenuCatalog::NOT_PORTED,
	'Unported members are greyed with a hint.');
$rejects(fn() => $build([['label' => 'Ghost', 'pageId' => 'no-such-page']]), 'an unknown page id');
$rejects(fn() => $build([['label' => 'Ghost', 'path' => '/no/such/page', 'grant' => 'x']]), 'a path no page serves');
$rejects(fn() => $build([['label' => 'Bare', 'path' => '/firewall/aliases']]), 'a path without a grant');
$rejects(fn() => $build([['label' => 'Nothing']]), 'a tab without a target');
$rejects(fn() => $build([['label' => 'Two', 'pageId' => 'general-setup', 'notPorted' => true]]), 'two targets');
$rejects(fn() => $build([['label' => 'Related', 'path' => '/firewall/aliases', 'grant' => 'aliases', 'related' => ['/no/such']]]), 'an unknown related path');
$rejects(fn() => $build([], ['generated' => 'nonsense']), 'an unknown generator');
$rejects(fn() => $build([], ['generated' => 'rules', 'template' => '/firewall']), 'a template without placeholder');
$rejects(fn() => $build([], ['condition' => 'unknown']), 'an unknown condition');
$rejects(fn() => $build([], ['parent' => 'missing']), 'an unknown parent');
$rejects(fn() => new NavigationDefinition($menu, [['id' => 'x', 'label' => 'X', 'items' => []], ['id' => 'x', 'label' => 'Y', 'items' => []]],
	$pageIds, $known), 'a repeated group id');
$rejects(fn() => new NavigationDefinition($menu, [['id' => 'a', 'label' => 'A', 'items' => []], ['id' => 'b', 'label' => 'B', 'items' => [], 'parent' => 'a'],
	['id' => 'c', 'label' => 'C', 'items' => [], 'parent' => 'b']], $pageIds, $known), 'a nested parent');

printf("Navigation definition: %d tab groups validated; filtering, generated interface tabs and payload checked.\n", count($definition->tabGroups));
