<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\CorePages;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\PageReader;
use FreeSense\Http\SystemCommand;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkCatalog(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$prefix = dirname(__DIR__) . '/src/usr/local';
$catalog = PageCatalog::standard();
$pages = $catalog->pages;
checkCatalog($pages == CorePages::definitions() && $pages !== [], 'The standard catalogue must hold the core definitions.');

// (a) Every module exists. (e) Grants are real permissions; forms and readers are real classes.
foreach ($pages as $page) {
	checkCatalog(is_file($prefix . '/www' . $page->module), "{$page->id}: module {$page->module} does not exist.");
	foreach ([$page->readGrant, $page->editorGrant] as $grant) {
		checkCatalog($grant === null || (ApiPermission::tryFrom($grant->value) === $grant && !str_ends_with($grant->value, ':write')),
			"{$page->id}: a page grant must be a read-type ApiPermission case.");
	}
	checkCatalog($page->forms === null || (enum_exists($page->forms) && is_subclass_of($page->forms, SystemCommand::class)),
		"{$page->id}: forms must name a SystemCommand enum.");
	checkCatalog($page->reader === null || is_subclass_of($page->reader, PageReader::class), "{$page->id}: reader must implement PageReader.");
	checkCatalog($page->reader !== null || $page->subPaths === [], "{$page->id}: a page without a reader has no data to serve.");
}

// (a2) The registries: each is a page-list class, ids, paths and modules are unique across them, and every registry file is wired in.
$seen = ['id' => [], 'path' => [], 'module' => []];
foreach (CorePages::REGISTRIES as $registry) {
	checkCatalog(is_callable([$registry, 'definitions']) && str_starts_with($registry, 'FreeSense\\Http\\Pages\\'), "$registry must be a registry class under Http\\Pages.");
	foreach ($registry::definitions() as $page) {
		checkCatalog($page instanceof PageDefinition, "$registry holds a record that is not a PageDefinition.");
		foreach (['id' => $page->id, 'path' => $page->path, 'module' => $page->module] as $kind => $value) {
			$owner = $seen[$kind][$value] ?? null;
			checkCatalog($owner === null, "$registry: the page $kind $value is already declared by $owner.");
			$seen[$kind][$value] = $registry;
		}
		checkCatalog(is_file($prefix . '/www' . $page->module), "$registry: {$page->id} points to the missing module {$page->module}.");
		checkCatalog(preg_match('~\bexport\s+async\s+function\s+render\s*\(\s*ctx\s*\)~', (string)file_get_contents($prefix . '/www' . $page->module)) === 1,
			"{$page->id}: {$page->module} must export async function render(ctx) (planning/webui-page-modules.md).");
	}
}
$registryFiles = array_map(static fn(string $file): string => 'FreeSense\\Http\\Pages\\' . basename($file, '.php'), glob($prefix . '/FreeSense/lib/Http/Pages/*.php') ?: []);
sort($registryFiles);
$wired = CorePages::REGISTRIES;
sort($wired);
checkCatalog($registryFiles === $wired, 'Every lib/Http/Pages registry must be listed in CorePages::REGISTRIES.');

// (a3) Query fields: a malformed declaration is refused, a page accepts only the declared fields with their constraints.
$withQuery = static fn(array $fields): PageDefinition => new PageDefinition('q-page', '/q-page', 'Q', 'Services', null,
	ApiPermission::VirtualIps, null, '/assets/other/q.js', null, null, [], PageDefinition::DEFAULT_ID_PATTERN, $fields);
new PageCatalog([$withQuery(['page' => 'int:1:500', 'search' => 'text:64', 'uid' => 'int', 'row' => 'hex32', 'sort' => 'enum:name|address'])]);
foreach ([['Page' => 'int'], ['page' => 'float'], ['page' => 'int:5:1'], ['page' => 'text:0'], ['page' => 'text:9999'], ['page' => 'enum:'],
	['page' => 'enum:A|b'], [0 => 'int'], ['a-b' => 'int'], ['page' => 'int:1']] as $bad) {
	try {
		new PageCatalog([$withQuery($bad)]);
		throw new LogicException('A malformed query field declaration was accepted: ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
$hex0 = str_repeat('0f', 16);
$query = $withQuery(['page' => 'int:1:500', 'search' => 'text:8', 'row' => 'hex32', 'sort' => 'enum:name|address']);
checkCatalog($query->query('') === [] && $query->query('page=7&sort=name&search=a%20b') === ['page' => '7', 'sort' => 'name', 'search' => 'a b']
	&& $query->query('row=' . $hex0) === ['row' => $hex0] && $query->query('search=') === ['search' => ''], 'Valid query fields must pass unchanged.');
foreach (['page=0', 'page=501', 'page=-1', 'page=01', 'page=', 'page=1.5', 'page=1&page=2', 'unknown=1', 'sort=other', 'sort=NAME', 'search=123456789',
	'search=%00', 'search=%c3%28', 'row=' . strtoupper($hex0), 'row=abc', 'page=%zz', 'PAGE=1', 'page[]=1'] as $raw) {
	try {
		$query->query($raw);
		throw new LogicException("The query $raw was accepted.");
	} catch (InvalidArgumentException) {
	}
}
checkCatalog((new ReflectionMethod(PageReader::class, 'read'))->getNumberOfParameters() === 4, 'A page reader receives the validated query as its fourth argument.');

// (d) Duplicates are refused: ids, paths, modules.
$first = $pages[0];
$other = static fn(string $id, string $path, string $module): PageDefinition => new PageDefinition($id, $path, 'X', 'Firewall', null,
	ApiPermission::VirtualIps, null, $module);
foreach ([[$first, $first], [$first, $other($first->id, '/other', '/assets/other/x.js')],
	[$first, $other('copy', $first->path, '/assets/other/x.js')], [$first, $other('copy', '/other', $first->module)],
	[$first, $other('copy', '/api/v1' . $first->path, '/assets/other/x.js')]] as $set) {
	try {
		new PageCatalog($set);
		throw new LogicException('A duplicate registration was accepted.');
	} catch (InvalidArgumentException) {
	}
}
foreach ([$other('Bad Id', '/x', '/assets/a/x.js'), $other('ok', '/x/', '/assets/a/x.js'), $other('ok', '/X', '/assets/a/x.js'),
	$other('ok', '/x', '/assets/../a/x.js'), $other('ok', '/x', '/assets/packages/a/page.js'), $other('ok', '/x', '/assets/vendor/a.js'),
	$other('ok', '/x', '/assets/a/x.css')] as $bad) {
	try {
		new PageCatalog([$bad]);
		throw new LogicException('An invalid definition was accepted: ' . $bad->id . ' ' . $bad->path . ' ' . $bad->module);
	} catch (InvalidArgumentException) {
	}
}

// (b) Every public script outside vendor, shared, shell and the package directory is registered once.
$explicit = [];
foreach (ManagementRoute::cases() as $route) {
	$file = $route->publicFile();
	if ($file !== null) {
		$explicit['/' . substr($file[0], 4)] = true;
	}
}
$assets = $prefix . '/www/assets';
$unregistered = [];
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($assets, FilesystemIterator::SKIP_DOTS));
foreach ($files as $file) {
	$relative = substr(str_replace('\\', '/', $file->getPathname()), strlen($assets));
	if (!str_ends_with($relative, '.js') || preg_match('~\A/(?:vendor|shared|shell|packages)/~', $relative)) {
		continue;
	}
	$path = '/assets' . $relative;
	$inCatalogue = in_array($path, $catalog->modules(), true);
	if ($inCatalogue && isset($explicit[$path])) {
		$unregistered[] = "$path is registered twice (catalogue and enum case)";
	} elseif (!$inCatalogue && !isset($explicit[$path])) {
		$unregistered[] = "$path is neither in the page catalogue nor an explicit asset";
	}
}
checkCatalog($unregistered === [], implode('; ', $unregistered));

// (c) A catalogued command enum lives entirely under its page. No other command may claim a catalogued page path.
$owned = [];
foreach ($pages as $page) {
	if ($page->forms === null) {
		continue;
	}
	foreach ($page->forms::cases() as $command) {
		checkCatalog(str_starts_with($command->path(), PageCatalog::API_PREFIX . $page->path), "{$page->id}: {$command->value} leaves the page.");
	}
	$owned[$page->forms] = $page->path;
}
$unconverted = 0;
foreach (ManagementRouter::systemCommands() as $id => $command) {
	$class = $command::class;
	if (defined($class . '::PAGE') && $catalog->match(constant($class . '::PAGE')) !== null) {
		checkCatalog(isset($owned[$class]), "$id: $class declares a catalogued PAGE path but is not the page's forms enum.");
	}
	if (!isset($owned[$class])) {
		++$unconverted;
	}
}

// (f) Reported only: the audit row of each page (menu section > title).
// The staged component copy has no planning directory; the audit is checked only where it exists.
$auditFile = dirname(__DIR__, 2) . '/planning/inventory/page-audit.tsv';
$audit = is_file($auditFile) ? (file($auditFile, FILE_IGNORE_NEW_LINES) ?: []) : [];
$titles = array_map(static fn(string $line): string => explode("\t", $line)[1] ?? '', $audit);
foreach ($audit === [] ? [] : $pages as $page) {
	$wanted = ($page->menuParent ?? $page->menuSection) . ' > ' . $page->title;
	if ($titles === [] || array_filter($titles, static fn(string $title): bool => str_contains($title, $wanted)) === []) {
		fwrite(STDERR, "NOTE: planning/inventory/page-audit.tsv has no row containing \"$wanted\" for page {$page->id}.\n");
	}
}

// Route resolution through the catalogue, including paths that must never resolve.
$hex = str_repeat('a1', 16);
foreach ($pages as $page) {
	$api = '/api/v1' . $page->path;
	// Editor surfaces exist only where the page declares them (a settings page has none).
	$expected = [$page->path => ManagementRoute::Shell, $api => ManagementRoute::CatalogData, $page->module => ManagementRoute::CatalogAsset];
	// A sample identifier of the page's own pattern (32 hex digits by default; a few pinned lists keep numeric 1.2 indexes).
	$sampleId = preg_match('~\A(?:' . $page->idPattern . ')\z~', $hex) === 1 ? $hex : '12';
	checkCatalog(!in_array('/edit/{id}', $page->subPaths, true) || preg_match('~\A(?:' . $page->idPattern . ')\z~', $sampleId) === 1,
		"{$page->id}: no sample identifier for its pattern.");
	$declared = ['/edit' => in_array('/edit', $page->subPaths, true), "/edit/$sampleId" => in_array('/edit/{id}', $page->subPaths, true)];
	foreach ($declared as $suffix => $present) {
		if ($present) {
			$expected += [$page->path . $suffix => ManagementRoute::Shell, $api . $suffix => ManagementRoute::CatalogData];
		} else {
			checkCatalog(ManagementRoute::resolve($page->path . $suffix) === null && ManagementRoute::resolve($api . $suffix) === null,
				"{$page->id} declares no $suffix surface, so none must resolve.");
		}
	}
	foreach ($expected as $path => $route) {
		checkCatalog(ManagementRoute::resolve($path) === $route, "$path must resolve to {$route->name}.");
	}
	foreach (["{$page->path}/", "{$page->path}/edit/", "{$page->path}/edit/" . strtoupper($hex), "{$page->path}/edit/" . substr($hex, 1),
		"{$page->path}/edit/$hex/", "{$page->path}/edit/$hex/x", "{$page->path}/edit/..", "{$page->path}/edit/%2e%2e", "$api/edit/%2e%2e%2f", "$api/edit/..%2f..%2f",
		"$api/", "$api/edit/$hex\n", "{$page->path}/edit/$hex\0", "{$page->path}/../firewall", "{$page->path}//edit", "/api/v1/api/v1{$page->path}",
		$page->module . '/', $page->module . '.map', substr($page->module, 0, -3) . '.JS',
			dirname($page->module) . '/../' . basename(dirname($page->module)) . '/' . basename($page->module),
		str_replace('/assets/', '/assets/%2e%2e/assets/', $page->module), $page->module . "\0", $page->module . '%00', "$api/delete"] as $bad) {
		checkCatalog(ManagementRoute::resolve($bad) === null, 'The path ' . json_encode($bad) . ' must not resolve.');
	}
	checkCatalog(ManagementRoute::CatalogData->permission() === null && ManagementRoute::CatalogAsset->permission() === null
		&& ManagementRoute::CatalogData->publicFile() === null && ManagementRoute::CatalogAsset->method() === 'GET',
		'The generic routes carry their grant on the page match, never in the enum.');
}
checkCatalog($catalog->match('/firewall/virtual-ips/edit/' . $hex)?->permission() === null
	&& $catalog->match('/api/v1/firewall/virtual-ips')?->permission() === ApiPermission::VirtualIps
	&& $catalog->match('/api/v1/firewall/virtual-ips/edit')?->permission() === ApiPermission::VirtualIpEditor
	&& $catalog->match('/api/v1/firewall/virtual-ips/edit/' . $hex)?->permission() === ApiPermission::VirtualIpEditor, 'Page grants resolve per surface.');

// Requests through the router with real identities: authorization precedes every data read.
$directory = sys_get_temp_dir() . '/fs-page-catalog-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
$cleanup = [];
try {
	$secret = str_repeat('B', 43);
	$users = ['reader' => ['page-firewall-virtualipaddresses', 'page-services-dnsresolver'],
		'editor' => ['page-firewall-virtualipaddresses', 'page-firewall-virtualipaddress-edit', 'page-services-dnsresolver', 'page-services-dnsresolver-edithost'],
		'plain' => []];
	$xml = '<freesense format="2.0"><system>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$xml .= '</system><restapi><enable/>' . $keys . '</restapi></freesense>';
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save($xml);
	$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
	$call = static function (ManagementRouter $router, string $method, string $uri, ?string $user = null) use ($bearer): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri];
		if ($user !== null) {
			$server['HTTP_AUTHORIZATION'] = $bearer($user);
		}
		return $router->dispatch($server)->packet();
	};
	$router = new ManagementRouter($prefix, $directory, '', '', 0);
	$vip = '/api/v1/firewall/virtual-ips';
	$hosts = '/api/v1/services/dns/host-overrides';
	// Public surfaces: the shell and the module need no credential. Anything else refuses before it reads.
	checkCatalog($call($router, 'GET', '/firewall/virtual-ips')['status'] === 200 && $call($router, 'GET', '/firewall/virtual-ips/edit/' . $hex)['status'] === 200
		&& $call($router, 'GET', '/assets/firewall/virtual-ips.js')['status'] === 200, 'The shell and module must be served without a credential.');
	// The Rules tab strip links /firewall?if=<interface>: a direct load or refresh of such a link serves the shell.
	checkCatalog($call($router, 'GET', '/firewall?if=lan')['status'] === 200 && $call($router, 'GET', '/firewall?if=floating')['status'] === 200,
		'A rules tab link must serve the shell.');
	foreach ([$vip, "$vip/edit", "$vip/edit/$hex", $hosts, "$hosts/edit", "$hosts/edit/$hex"] as $uri) {
		checkCatalog($call($router, 'GET', $uri)['status'] === 401, "An unauthenticated read of $uri must answer 401.");
		$denied = $call($router, 'GET', $uri, 'plain');
		checkCatalog($denied['status'] === 403 && !isset($denied['body']['data']), "A key without the grant must not read $uri.");
	}
	foreach ([$vip, $hosts] as $uri) {
		$list = $call($router, 'GET', $uri, 'reader');
		checkCatalog($list['status'] === 200 && isset($list['body']['data']['revision']), "A reader must list $uri.");
		foreach (["$uri/edit", "$uri/edit/$hex"] as $editor) {
			$refused = $call($router, 'GET', $editor, 'reader');
			checkCatalog($refused['status'] === 403 && !isset($refused['body']['data']), "A reader must not open the editor $editor.");
		}
		checkCatalog($call($router, 'GET', "$uri/edit", 'editor')['status'] === 200, "The editor grant must open $uri/edit.");
		checkCatalog($call($router, 'GET', "$uri/edit/$hex", 'editor')['status'] === 404, "An unknown row of $uri must answer 404 after authorization.");
		checkCatalog($call($router, 'GET', "$uri?x=1", 'reader')['status'] === 400, "$uri must refuse a query.");
	}
	// Unknown paths and traversal attempts never reach a reader or the file system.
	foreach (['/api/v1/firewall/virtual-ips/edit/../x', '/api/v1/firewall/virtual-ips/%2e%2e/aliases', "$vip/edit/%2e%2e%2f",
		'/assets/firewall/%2e%2e/firewall/virtual-ips.js', '/assets/firewall/../firewall/virtual-ips.js', '/assets/firewall/virtual-ips.js/',
		'/assets/firewall/virtual-ips.js%00', '/firewall/virtual-ips/edit/' . strtoupper($hex), '/firewall/virtual-ipz', '/api/v1/firewall/virtual-ips/delete'] as $uri) {
		checkCatalog($call($router, 'GET', $uri, 'editor')['status'] === 404, 'Expected 404 for ' . $uri . '.');
	}
	// Methods: pages and modules are GET only, the data path adds PUT for its commands, nothing else.
	foreach (['/firewall/virtual-ips', '/assets/firewall/virtual-ips.js', "$vip/edit/$hex"] as $uri) {
		foreach (['POST', 'DELETE', 'PATCH'] as $method) {
			checkCatalog($call($router, $method, $uri, 'editor')['status'] === 405, "$method on $uri must answer 405.");
		}
	}
	$put = $call($router, 'POST', $vip, 'editor');
	checkCatalog($put['status'] === 405 && ($put['headers']['Allow'] ?? '') === 'GET, PUT', 'The data path must advertise GET and PUT.');
	// The session publishes the pages of this identity only. Existing permission flags remain.
	$session = static fn(string $user): array => $call($router, 'GET', '/api/v1/session', $user)['body']['data'];
	$byId = static fn(array $data): array => array_column($data['pages'] ?? [], null, 'id');
	$reader = $byId($session('reader'));
	// Every account of this fixture holds "REST API access", which in 1.2 also opens the API guide and explorer
	// (system_restapi_explorer.php); RestApiAccessTest checks that an account without it sees neither.
	checkCatalog(array_keys($reader) === ['system-restapi-guide', 'system-restapi-explorer', 'virtual-ips', 'dns-host-overrides'] && $reader['virtual-ips']['allowed'] === ['read' => true, 'edit' => false]
		&& $reader['virtual-ips']['path'] === '/firewall/virtual-ips' && $reader['virtual-ips']['menuSection'] === 'Firewall' && $reader['virtual-ips']['menuParent'] === null
		&& $reader['dns-host-overrides']['menuParent'] === 'DNS Resolver' && $reader['dns-host-overrides']['title'] === 'Host Overrides', 'The reader pages are wrong.');
	// The browser routes by these records: module and sub-paths travel with each listed page.
	checkCatalog($reader['virtual-ips']['module'] === '/assets/firewall/virtual-ips.js' && $reader['virtual-ips']['subPaths'] === ['/edit', '/edit/{id}']
		&& $reader['dns-host-overrides']['module'] === '/assets/services/dns-hosts.js', 'The session pages must carry module and subPaths.');
	checkCatalog($byId($session('editor'))['virtual-ips']['allowed'] === ['read' => true, 'edit' => true]
		&& array_column($session('plain')['pages'] ?? [], 'id') === ['system-restapi-guide', 'system-restapi-explorer'], 'Editor flags or the page list of an account without page grants are wrong.');
	$data = $session('editor');
	checkCatalog(($data['permissions']['virtualIps'] ?? false) === true && ($data['permissions']['virtualIpEditor'] ?? false) === true
		&& ($data['permissions']['dnsHostEditor'] ?? false) === true && ($data['permissions']['resolver'] ?? false) === true, 'Existing permission flags were dropped.');
	// A module is served only from inside the installed asset directory: missing and linked files answer 404.
	$bare = $directory . '/prefix';
	mkdir($bare . '/www/assets/firewall', 0700, true);
	mkdir($bare . '/FreeSense/web', 0700, true);
	$isolated = new ManagementRouter($bare, $directory, '', '', 0);
	checkCatalog($call($isolated, 'GET', '/assets/firewall/virtual-ips.js')['status'] === 404, 'A missing module must answer 404.');
	file_put_contents($directory . '/outside.js', 'secret');
	if (@symlink($directory . '/outside.js', $bare . '/www/assets/firewall/virtual-ips.js')) {
		checkCatalog($call($isolated, 'GET', '/assets/firewall/virtual-ips.js')['status'] === 404, 'A linked module must answer 404.');
	}
	// A file next to a catalogued module is not served for that reason.
	file_put_contents($bare . '/www/assets/firewall/secret.js', 'secret');
	checkCatalog($call($isolated, 'GET', '/assets/firewall/secret.js')['status'] === 404, 'An uncatalogued file was served.');
} finally {
	$remove = static function (string $path) use (&$remove): void {
		if (is_link($path) || is_file($path)) {
			unlink($path);
		} elseif (is_dir($path)) {
			foreach (scandir($path) as $entry) {
				if ($entry !== '.' && $entry !== '..') {
					$remove($path . '/' . $entry);
				}
			}
			rmdir($path);
		}
	};
	$remove($directory);
}
printf("Page catalogue: %d pages checked for modules, grants, duplicates, routing, authorization order and session flags; %d system commands not yet catalogued.\n",
	count($pages), $unconverted);
