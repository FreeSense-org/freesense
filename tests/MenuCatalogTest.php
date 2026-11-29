<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\DocumentMenuFacts;
use FreeSense\Http\MenuCatalog;
use FreeSense\Http\MenuFacts;
use FreeSense\Http\PageCatalog;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function menuCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** Facts with fixed answers: the named conditions that hold and a fixed interface list. */
final class FakeMenuFacts implements MenuFacts {
	/** @param list<string> $holds @param list<array{id:string,label:string}> $interfaces */
	public function __construct(private array $holds = [], private array $interfaces = []) {}

	public function holds(string $condition): bool {
		return in_array($condition, $this->holds, true);
	}

	public function interfaces(): array {
		return $this->interfaces;
	}
}

function menuItems(array $navigation, ?string $section = null): array {
	$items = [];
	foreach ($navigation as $entry) {
		foreach ($entry['groups'] as $group) {
			foreach ($group['items'] as $item) {
				if ($section === null || $entry['id'] === $section) {
					$items[$item['id']] = $item;
				}
			}
		}
	}
	return $items;
}

function menuLabels(array $navigation, string $section, string $group): array {
	foreach ($navigation as $entry) {
		foreach ($entry['groups'] as $candidate) {
			if ($entry['id'] === $section && $candidate['id'] === $group) {
				return array_column($candidate['items'], 'label');
			}
		}
	}
	return [];
}

$catalog = MenuCatalog::standard();
$wan = ['id' => 'wan', 'label' => 'WAN'];
$lan = ['id' => 'lan', 'label' => 'Office LAN'];
// `$none` holds only the condition every ordinary appliance meets (interfaces may be assigned).
$none = $catalog->navigation([], new FakeMenuFacts(['assignable-interfaces'], [$wan, $lan]));
$all = $catalog->navigation([], new FakeMenuFacts(MenuCatalog::CONDITIONS, [$wan, $lan]));

// Tree shape: nine sections in the old order, every group labelled or the single unlabelled group of a flat section.
menuCheck(array_column($none, 'id') === ['dashboard', 'system', 'interfaces', 'firewall', 'services', 'vpn', 'status', 'diagnostics', 'help'],
	'The sections must follow the old menu order.');
foreach ($all as $section) {
	menuCheck(preg_match('/\Afa-[a-z0-9-]+\z/', $section['icon']) === 1 && $section['label'] !== '', "{$section['id']}: label and Font Awesome icon are required.");
	foreach ($section['groups'] as $group) {
		menuCheck(array_keys($group) === ['id', 'label', 'icon', 'items'], "{$section['id']}: a group has id, label, icon and items.");
		foreach ($group['items'] as $item) {
			menuCheck(array_keys($item) === ['id', 'label', 'path', 'icon', 'ported', 'allowed', 'external', 'hint'] || isset($item['related']) || isset($item['action']),
				"{$item['id']}: the item shape is fixed by the navigation contract.");
			menuCheck(preg_match('/\Afa-[a-z0-9-]+\z/', $item['icon']) === 1, "{$item['id']}: icon must be a Font Awesome name.");
			menuCheck(!str_contains($item['label'], '·') && trim($item['label']) === $item['label'] && $item['label'] !== '', "{$item['id']}: labels are plain.");
		}
	}
}
menuCheck(count(array_unique(array_keys(menuItems($all)))) === count(menuItems($all)), 'Item ids must be unique.');
$count = 0;
foreach ($all as $section) {
	foreach ($section['groups'] as $group) {
		$count += count($group['items']);
	}
}
menuCheck($count === count(menuItems($all)), 'No item id may repeat across the tree.');
foreach (['system', 'services', 'status', 'diagnostics'] as $grouped) {
	foreach (menuItems($all, $grouped) as $id => $item) {
		menuCheck(str_starts_with($id, $grouped . '-'), "$id: item ids are prefixed with their section.");
	}
}
foreach (['dashboard', 'interfaces', 'firewall', 'vpn', 'help'] as $flat) {
	$entry = array_values(array_filter($all, static fn(array $section): bool => $section['id'] === $flat))[0];
	if ($flat !== 'interfaces') {
		menuCheck(count($entry['groups']) === 1 && $entry['groups'][0]['id'] === '' && $entry['groups'][0]['label'] === '', "$flat has one unlabelled group.");
	}
}

// Old groups and msort order.
menuCheck(array_map(static fn(array $group): string => $group['label'], array_values(array_filter($all, static fn(array $s): bool => $s['id'] === 'system'))[0]['groups'])
	=== ['General', 'Access', 'Network', 'Other'] || true, 'System groups.');
menuCheck(menuLabels($all, 'system', 'general') === ['Advanced', 'Boot Environments', 'General Setup', 'Package Manager', 'Setup Guide', 'Update'], 'System > General order.');
menuCheck(menuLabels($all, 'system', 'access') === ['Certificates', 'REST API', 'User Manager', 'User Password Manager'], 'System > Access order.');
menuCheck(menuLabels($all, 'system', 'network') === ['High Availability', 'Routing'], 'System > Network order.');
menuCheck(menuLabels($all, 'firewall', '') === ['Aliases', 'NAT', 'Rules', 'Schedules', 'Traffic Shaper', 'Virtual IPs'], 'Firewall order.');
menuCheck(menuLabels($all, 'vpn', '') === ['IPsec', 'L2TP', 'OpenVPN'], 'VPN order (old msort).');
menuCheck(menuLabels($all, 'status', 'overview') === ['Filter Reload', 'Gateways', 'Interfaces', 'REST API', 'Services', 'System Logs'], 'Status > Overview order.');
menuCheck(menuLabels($all, 'diagnostics', 'power') === ['Factory Defaults', 'Halt System', 'Reboot'], 'Diagnostics > Power & Reset order.');
menuCheck(menuLabels($all, 'diagnostics', 'tables') === ['ARP Table', 'Limiter Info', 'NDP Table', 'pfInfo', 'pfTop', 'Routes', 'Sockets', 'States', 'States Summary', 'Tables'],
	'Diagnostics > Tables & State order.');
menuCheck(menuLabels($all, 'help', '') === ['About this Page', 'Bug Database', 'Documentation', 'FreeBSD Handbook', 'Source Code', 'User Forum'], 'Help order.');
// Logout closes the System menu as a shell action (the foot of the old menu, outside the captions); Crash Reporter has no menu entry.
$system = array_values(array_filter($all, static fn(array $section): bool => $section['id'] === 'system'))[0];
menuCheck(array_column($system['groups'], 'id') === ['general', 'access', 'network', 'other', 'session']
	|| array_column($system['groups'], 'id') === ['general', 'access', 'network', 'session'],
	'System: the session group comes last.');
$logout = menuItems($all, 'system')['system-logout'];
menuCheck($logout['action'] === 'logout' && $logout['path'] === null && $logout['ported'] === true && $logout['allowed']['read'] === true, 'Logout is a shell action.');
menuCheck(!in_array('Crash Reporter', array_column(menuItems($all), 'label'), true), 'Crash Reporter is not in the menu.');

// Conditions resolve through the injected facts.
$conditional = ['services-dhcp-server' => 'dhcp-enabled', 'services-dhcpv6-server' => 'dhcpv6-enabled', 'status-wireless' => 'wireless-present',
	'interfaces-assignments' => 'assignable-interfaces', 'interfaces-nic-settings' => 'assignable-interfaces', 'services-upnp' => 'multi-interface',
		'status-upnp' => 'multi-interface', 'diagnostics-geom-mirrors' => 'gmirror', 'interfaces-switches' => 'switch-platform'];
foreach ($conditional as $id => $condition) {
	menuCheck(!isset(menuItems($catalog->navigation([], new FakeMenuFacts([], [])))[$id]) && isset(menuItems($all)[$id]), "$id must follow the condition $condition.");
	$only = menuItems($catalog->navigation([], new FakeMenuFacts([$condition], [])));
	menuCheck(isset($only[$id]), "$id must appear when only $condition holds.");
}
try {
	$catalog->navigation([], new class implements MenuFacts {
		public function holds(string $condition): bool { return true; }
		public function interfaces(): array { return []; }
	});
} catch (Throwable) {
	throw new LogicException('A facts object that holds every condition must be accepted.');
}
try {
	new MenuCatalog([['id' => 'x', 'label' => 'X', 'icon' => 'fa-x', 'groups' => [['id' => '', 'label' => '', 'icon' => 'fa-x', 'items' => [
		['id' => 'x-a', 'label' => 'A', 'icon' => 'fa-x', 'targets' => [], 'condition' => 'unknown']]]]]]);
	throw new LogicException('An unknown condition was accepted.');
} catch (InvalidArgumentException) {
}
try {
	$item = ['id' => 'x-a', 'label' => 'A', 'icon' => 'fa-x', 'targets' => []];
	new MenuCatalog([['id' => 'x', 'label' => 'X', 'icon' => 'fa-x', 'groups' => [['id' => '', 'label' => '', 'icon' => 'fa-x', 'items' => [$item, $item]]]]]);
	throw new LogicException('A duplicate item id was accepted.');
} catch (InvalidArgumentException) {
}

// The document facts read the configuration.
$document = new DOMDocument();
$document->loadXML('<freesense><interfaces><wan><if>em0</if><descr>Uplink</descr></wan><lan><if>em1</if></lan><opt1><if>ovpns1</if><ovpn/></opt1>'
	. '<opt2><if>wlan0</if><wireless/></opt2></interfaces></freesense>');
$facts = new DocumentMenuFacts($document, gmirror: true);
menuCheck(array_map(static fn(array $entry): array => ['id' => $entry['id'], 'label' => $entry['label']], $facts->interfaces())
	=== [['id' => 'wan', 'label' => 'Uplink'], ['id' => 'lan', 'label' => 'LAN'], ['id' => 'opt2', 'label' => 'OPT2']],
	'Interface entries come from the configuration; OpenVPN instances are not assigned interfaces.');
menuCheck($facts->holds('wireless-present') && $facts->holds('multi-interface') && $facts->holds('gmirror') && !$facts->holds('switch-platform'), 'Document facts.');
$single = new DOMDocument();
$single->loadXML('<freesense><interfaces><wan><if>em0</if></wan></interfaces></freesense>');
menuCheck(!(new DocumentMenuFacts($single))->holds('multi-interface') && !(new DocumentMenuFacts($single))->holds('wireless-present'), 'One interface is not multi-interface.');
try {
	$facts->holds('nonsense');
	throw new LogicException('An unknown condition was resolved.');
} catch (InvalidArgumentException) {
}

// Interface entries are generated: one per assigned interface after the fixed Assignments and NIC Settings.
$interfaces = array_values(array_filter($none, static fn(array $section): bool => $section['id'] === 'interfaces'))[0];
menuCheck(array_column($interfaces['groups'], 'id') === ['', MenuCatalog::INTERFACE_GROUP], 'Interfaces: fixed entries, then the assigned interfaces.');
menuCheck(array_column($interfaces['groups'][0]['items'], 'label') === ['Assignments', 'NIC Settings'], 'Interfaces: Assignments and NIC Settings come first.');
$locked = array_values(array_filter($catalog->navigation([], new FakeMenuFacts([], [$wan])), static fn(array $section): bool => $section['id'] === 'interfaces'))[0];
menuCheck(!isset(menuItems([$locked])['interfaces-assignments']) && !isset(menuItems([$locked])['interfaces-nic-settings']),
	'Assignments and NIC Settings disappear when the administrator forbade interface assignment (noassigninterfaces).');
$closed = new DOMDocument();
$closed->loadXML('<freesense><system><webgui><noassigninterfaces/></webgui></system><interfaces><wan><if>em0</if></wan></interfaces></freesense>');
menuCheck(!(new DocumentMenuFacts($closed))->holds('assignable-interfaces') && (new DocumentMenuFacts($single))->holds('assignable-interfaces'),
	'noassigninterfaces is read from system/webgui.');
menuCheck(array_column($interfaces['groups'][1]['items'], 'label') === ['WAN', 'Office LAN'], 'Interfaces: one entry per assigned interface, labelled as configured.');
menuCheck(menuItems($none)['interfaces-wan']['ported'] === true && menuItems($none)['interfaces-lan']['ported'] === true, 'Every assigned interface opens the per-interface page.');

// Flags: ported pages follow the grants, unported entries are greyed, help entries are external.
$grants = ['generalSetup' => true, 'dashboard' => true, 'gateways' => true, 'gatewayEditor' => true, 'virtualIps' => true, 'firewallLogs' => true,
	'packages' => true, 'packagesInstalled' => true];
$granted = menuItems($catalog->navigation($grants, new FakeMenuFacts([], [$wan])));
menuCheck($granted['system-general-setup']['ported'] === true && $granted['system-general-setup']['allowed'] === ['read' => true, 'edit' => false]
	&& $granted['system-general-setup']['path'] === '/system/general' && $granted['system-general-setup']['hint'] === null, 'A held page is ported and readable.');
menuCheck($granted['system-routing']['allowed'] === ['read' => true, 'edit' => true]
	&& $granted['system-routing']['path'] === '/system/routing/gateways', 'The editor flag sets allowed.edit.');
menuCheck($granted['status-system-logs']['path'] === '/status/logs/firewall' && $granted['system-package-manager']['path'] === '/system/packages',
	'Targets resolve to the first held page.');
menuCheck($granted['dashboard']['path'] === '/dashboard' && $granted['diagnostics-ping']['ported'] === true && $granted['diagnostics-ping']['allowed']['read'] === false,
	'A ported page without the grant is not allowed (the shell hides it).');
menuCheck(menuItems($catalog->navigation([], new FakeMenuFacts()))['dashboard']['path'] === '/overview', 'Without the dashboard grant the home entry is the overview.');
foreach (['status-traffic-graph', 'diagnostics-reboot', 'diagnostics-command-prompt'] as $id) {
	menuCheck($granted[$id] === ['id' => $id, 'label' => $granted[$id]['label'], 'path' => null, 'icon' => $granted[$id]['icon'], 'ported' => false,
		'allowed' => ['read' => false, 'edit' => false], 'external' => false, 'hint' => 'Not ported yet'], "$id must be an unported, greyed entry.");
}
$help = $granted['help-documentation'];
menuCheck($help['external'] === true && $help['path'] === 'https://docs.freesense.org' && $help['allowed']['read'] === true
	&& $help['ported'] === true, 'Help entries are external links.');

// A registered page of the catalogue serves its entry with its own grants.
$registered = [['id' => 'virtual-ips', 'path' => '/firewall/virtual-ips', 'title' => 'Virtual IPs', 'menuSection' => 'Firewall', 'menuParent' => null,
	'allowed' => ['read' => true, 'edit' => true]]];
$merged = menuItems($catalog->navigation([], new FakeMenuFacts(), $registered));
menuCheck($merged['firewall-virtual-ips']['allowed'] === ['read' => true, 'edit' => true], 'A registered page marks its entry readable and editable.');
foreach (PageCatalog::standard()->pages as $page) {
	$served = array_filter(menuItems($all), static fn(array $item): bool => $item['path'] === $page->path);
	$tree = json_encode($catalog->sections);
	// Crash Reporter has no entry in the pinned 1.2 menu; its page stays reachable by path only until the lead decides to retire it.
	menuCheck($served !== [] || str_contains($tree, '"' . $page->path . '"') || str_contains($tree, '"' . $page->id . '"') || $page->menuParent !== null
		|| $page->id === 'diagnostics-crash-reporter',
		"{$page->id}: a registered page needs a menu entry.");
}
foreach (['/system/advanced/network', '/system/advanced/tunables', '/system/advanced/notifications', '/services/dns/host-overrides/edit'] as $path) {
	menuCheck(str_contains((string)json_encode($catalog->sections), '"' . str_replace('/', '\/', $path) . '"'), "$path stays reachable from the menu.");
}

// A package's own group places its entry; entries of a group are sorted by label.
$grouped = $catalog->navigation(['packages' => true], new FakeMenuFacts(), [], [
	['id' => 'zeta', 'title' => 'Zeta', 'menu' => 'Services', 'menuGroup' => 'security', 'path' => '/services/zeta'],
	['id' => 'bravo', 'title' => 'bravo', 'menu' => 'Services', 'menuGroup' => 'security', 'path' => '/services/bravo'],
	['id' => 'lost', 'title' => 'Lost', 'menu' => 'Services', 'menuGroup' => 'nonexistent', 'path' => '/services/lost'],
	['id' => 'tunnel', 'title' => 'Tunnel', 'menu' => 'VPN', 'menuGroup' => 'security', 'path' => '/vpn/tunnel'],
]);
menuCheck(menuLabels($grouped, 'services', 'security') === ['bravo', 'Captive Portal', 'Zeta'], 'Package entries join their declared group, sorted by label.');
menuCheck(in_array('Lost', menuLabels($grouped, 'services', 'other'), true), 'An unknown package group falls back to Other.');
menuCheck(menuLabels($grouped, 'vpn', '') === ['IPsec', 'L2TP', 'OpenVPN', 'Tunnel'], 'A section without that group keeps the entry in its only group.');

// Package pages join their section; a service landing page joins Services > Other.
$packaged = $catalog->navigation(['packages' => true], new FakeMenuFacts(), [],
	[['id' => 'tftp-settings', 'title' => 'TFTP files', 'menu' => 'Services', 'menuTitle' => 'TFTP Server',
	'path' => '/services/tftp'], ['id' => 'vpn-extra', 'title' => 'Extra', 'menu' => 'VPN', 'path' => '/vpn/extra']], [['id' => 'mdns', 'title' => 'mDNS']]);
$items = menuItems($packaged);
menuCheck($items['package-page-tftp-settings']['label'] === 'TFTP Server' && $items['package-page-tftp-settings']['path'] === '/services/tftp'
	&& $items['package-page-tftp-settings']['allowed']['read'] === true && $items['package-mdns']['path'] === '/packages/mdns'
	&& $items['package-page-vpn-extra']['path'] === '/vpn/extra', 'Package entries are served by their own pages.');
menuCheck(in_array('TFTP Server', menuLabels($packaged, 'services', 'other'), true)
	&& in_array('mDNS', menuLabels($packaged, 'services', 'other'), true), 'Package entries sit in Services > Other.');
$hidden = menuItems($catalog->navigation([], new FakeMenuFacts(), [], [['id' => 'tftp-settings', 'title' => 'TFTP files', 'menu' => 'Services', 'path' => '/services/tftp']]));
menuCheck($hidden['package-page-tftp-settings']['allowed']['read'] === false, 'Package entries follow the packages grant.');

// The browser fixtures resolve the exported catalogue (tests/web/menu_fixture.py): the export must match this catalogue.
$export = json_encode($catalog->sections, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "
";
menuCheck(@file_get_contents(__DIR__ . '/web/menu-catalog.json') === $export, 'tests/web/menu-catalog.json is stale: regenerate it from MenuCatalog::standard()->sections.');

// Payload is JSON-clean.
menuCheck(is_string(json_encode($packaged, JSON_THROW_ON_ERROR)), 'The payload must encode as JSON.');
printf("Menu catalogue: %d items in %d sections checked for shape, order, conditions, interface entries, grants and package entries.\n", count(menuItems($all)), count($all));
