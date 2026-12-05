<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\System\MiscSettingsForm;
use FreeSense\Http\System\MiscSettingsPage;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\System\Misc\MemoryBudget;
use FreeSense\System\Misc\MiscSettings;
use FreeSense\System\Native\SystemFacts;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function miscCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** Facts that report one memory shape; everything else is refused. */
final class MiscMemoryFacts implements SystemFacts {
	public function __construct(public ?array $memory) {}
	public function sysctl(string $name): int|string|array { throw new RuntimeException('refused'); }
	public function sysctlOrNull(string $name): int|string|array|null { return null; }
	public function sysctlTree(string $prefix): array { return []; }
	public function kenv(string $name): string { throw new RuntimeException('refused'); }
	public function kenvOrNull(string $name): ?string { return null; }
	public function uptime(): array { return ['boot' => 0, 'seconds' => 0]; }
	public function loadAverage(): array { return ['one' => 0.0, 'five' => 0.0, 'fifteen' => 0.0]; }
	public function memory(): array { return $this->memory ?? throw new RuntimeException('refused'); }
	public function mounts(): array { return []; }
	public function interfaces(): array { return []; }
}

const MISC_PASSWORD = 'pw-never-in-a-response-9Qz';
$gib = 1024 ** 3;
$facts = new MiscMemoryFacts(['physical' => 4 * $gib, 'pagesize' => 4096, 'pages' => ['free' => intdiv($gib, 4096)],
	'swap' => ['devices' => 1, 'pages' => intdiv($gib, 4096), 'used' => 0]]);
$budget = new MemoryBudget($facts);
miscCheck($budget->available() === ['ram' => $gib, 'withSwap' => 2 * $gib], 'Free memory and swap add up.');
miscCheck((new MemoryBudget(new MiscMemoryFacts(null)))->available() === null
	&& (new MemoryBudget(new MiscMemoryFacts(['physical' => 0, 'pagesize' => 4096, 'pages' => [], 'swap' => ['devices' => 0, 'pages' => 0, 'used' => 0]])))->available() === null,
	'Missing memory facts mean unknown, not zero.');

// A synthetic 1.2 system section: proxy, flags, held elements and unknown elements.
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname><proxyurl>proxy.example.net</proxyurl><proxyport>3128</proxyport>'
	. '<proxyuser>svc</proxyuser><proxypass>' . MISC_PASSWORD . '</proxypass><lb_use_sticky/><srctrack>30</srctrack>'
	. '<gw_down_kill_states>down</gw_down_kill_states><skip_rules_gw_down/><harddiskstandby>24</harddiskstandby>'
	. '<captiveportalbackup>3</captiveportalbackup><php_memory_limit>256</php_memory_limit><pkg_nochecksig/><future>keep</future></system>'
	. '<interfaces><lan><enable/><if>em0</if></lan></interfaces><filter><rule><descr>a &amp; b</descr></rule></filter><other><x>1</x></other></freesense>';
$sectionBytes = static fn(DOMDocument $d, string $tag): string => $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
$doc = ConfigurationDocument::parse($fixture);
$view = MiscSettings::view($doc);
miscCheck($view['proxyurl'] === 'proxy.example.net' && $view['proxyport'] === 3128 && $view['proxyuser'] === 'svc' && $view['proxypassSet'] === true
	&& $view['lb_use_sticky'] === true && $view['srctrack'] === 30 && $view['gw_down_kill_states'] === 'down' && $view['skip_rules_gw_down'] === true
	&& $view['schedule_states'] === false && $view['remove_failover_states_default'] === 'default' && !array_key_exists('use_mfs_tmp_size', $view),
	'A 1.2 configuration reads into the page values.');
miscCheck(!str_contains(json_encode($view), MISC_PASSWORD) && !array_key_exists('proxypass', $view), 'The proxy password is never part of a view.');
miscCheck(MiscSettings::held($doc) === ['harddiskstandby' => true, 'captiveportalbackup' => true, 'php_memory_limit' => true, 'pkg_nochecksig' => true],
	'The held elements are reported as kept.');

$untouched = [];
foreach (['interfaces', 'filter', 'other'] as $tag) {
	$untouched[$tag] = $sectionBytes($doc, $tag);
}
$dir = sys_get_temp_dir() . '/fs20-misc-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($fixture);
	$store->editDocument(static fn() => null);
	$normalised = $store->read();
	$current = static fn(): array => MiscSettings::view($store->document());
	/** The submission a browser sends with the page unchanged (the password is left out: unchanged). */
	$body = static function (array $over = []) use ($current): array {
		$v = $current();
		$base = ['revision' => $v['revision'], 'proxyurl' => $v['proxyurl'], 'proxyuser' => $v['proxyuser']];
		foreach (['proxyport', 'srctrack', 'use_mfs_tmp_size', 'use_mfs_var_size', 'rrdbackup', 'dhcpbackup', 'logsbackup'] as $n) {
			if (isset($v[$n])) {
				$base[$n] = $v[$n];
			}
		}
		foreach (array_merge(MiscSettings::FLAGS, ['lb_use_sticky', 'remove_failover_states_default', 'gw_down_kill_states']) as $n) {
			$base[$n] = $v[$n];
		}
		foreach ($over as $name => $value) {
			if ($value === null) {
				unset($base[$name]);
			} else {
				$base[$name] = $value;
			}
		}
		if ($base['lb_use_sticky'] === false && !array_key_exists('srctrack', $over)) {
			unset($base['srctrack']);
		}
		return $base;
	};
	$submit = static function (array $input, ?Closure $authorize = null) use ($store, $budget): array {
		try {
			$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], MiscSettingsForm::Save->schema(), json_encode($input, JSON_THROW_ON_ERROR));
		} catch (FormError $error) {
			throw new FormError($error->status, 'x', $error->getMessage() . ' ' . json_encode($error->fields) . ' '
				. json_encode(array_diff_key($input, ['revision' => 1])), $error->fields);
		}
		return MiscSettingsForm::Save->execute($store, $values, $authorize ?? static fn() => null, $budget);
	};
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			miscCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal on ' . ($field ?? 'the request') . '.');
	};

	// An unchanged save writes nothing.
	$receipt = $submit($body());
	miscCheck($store->read() === $normalised && $receipt['reboot'] === false && $receipt['message'] === 'The settings were saved.',
		'Saving unchanged settings leaves the file byte for byte.');
	miscCheck(!str_contains(json_encode($receipt), MISC_PASSWORD), 'The save receipt carries no secret.');

	// Refusals: field errors name their field and write nothing.
	foreach ([
		[['proxyurl' => 'bad host!'], 'proxyurl'], [['proxyuser' => 'a:b'], 'proxyuser'], [['proxypass' => ''], 'proxypass'],
		[['proxypass' => "line\nbreak"], 'proxypass'], [['proxyport' => 70000], 'proxyport'], [['proxyport' => 0], 'proxyport'],
		[['use_mfs_tmp_size' => 39], 'use_mfs_tmp_size'], [['use_mfs_var_size' => 59], 'use_mfs_var_size'],
		[['rrdbackup' => 25], 'rrdbackup'], [['dhcpbackup' => -1], 'dhcpbackup'], [['gw_down_kill_states' => 'sometimes'], 'gw_down_kill_states'],
		[['remove_failover_states_default' => ''], 'remove_failover_states_default'], [['schedule_states' => 'yes'], 'schedule_states'],
		[['use_mfs_tmpvar' => true, 'use_mfs_tmp_size' => 1000, 'use_mfs_var_size' => 1049], 'use_mfs_tmp_size'],
		[['lb_use_sticky' => false, 'srctrack' => 5], 'srctrack'], [['srctrack' => 2147483648], 'srctrack'], [['proxyurl' => null], 'proxyurl'],
	] as [$over, $field]) {
		$reject(fn() => $submit($body($over)), 422, $field);
	}
	$reject(fn() => $submit($body(['extra' => 1])), 422);
	$reject(fn() => $submit($body(['revision' => str_repeat('1', 64)])), 409);
	$reject(fn() => $submit($body(), static fn() => throw new FormError(403, 'forbidden', 'Access withdrawn.')), 403);
	miscCheck($store->read() === $normalised, 'A refusal writes nothing.');

	// The RAM disk check uses memory plus swap: 2048 MiB fit exactly, one MiB more does not, and enabling asks for a reboot.
	$receipt = $submit($body(['use_mfs_tmpvar' => true, 'use_mfs_tmp_size' => 1000, 'use_mfs_var_size' => 1048]));
	miscCheck($receipt['reboot'] === true && str_contains($receipt['message'], 'Reboot') && $receipt['use_mfs_tmpvar'] === true
		&& $receipt['use_mfs_tmp_size'] === 1000, 'Enabling the RAM disks saves the sizes and asks for a reboot.');
	$before = $store->read();
	$reject(fn() => $submit($body(['use_mfs_tmp_size' => 1000, 'use_mfs_var_size' => 1049])), 422, 'use_mfs_tmp_size');
	miscCheck($store->read() === $before, 'An oversized RAM disk pair writes nothing.');
	miscCheck($submit($body(['rrdbackup' => 6, 'logsbackup' => 24]))['reboot'] === false, 'Changing only a backup interval needs no reboot.');
	miscCheck($submit($body(['use_mfs_var_size' => 1040]))['reboot'] === true, 'Changing a size while RAM disks are on asks for a reboot.');
	// Blank optional numbers remove their elements; the held elements stay.
	$submit($body(['use_mfs_tmpvar' => false, 'use_mfs_tmp_size' => null, 'use_mfs_var_size' => null, 'rrdbackup' => null, 'logsbackup' => 0, 'proxyport' => null]));
	$xml = $store->read();
	foreach (['use_mfs_tmp_size', 'use_mfs_var_size', 'rrdbackup', 'logsbackup', 'proxyport', 'use_mfs_tmpvar'] as $gone) {
		miscCheck(!str_contains($xml, "<$gone"), "A blank $gone removes the element.");
	}
	foreach (['<harddiskstandby>24</harddiskstandby>', '<captiveportalbackup>3</captiveportalbackup>', '<php_memory_limit>256</php_memory_limit>', '<pkg_nochecksig/>',
		'<future>keep</future>'] as $kept) {
		miscCheck(str_contains($xml, $kept), "The held element $kept stays.");
	}
	// Load balancing goes through the existing class and keeps its rules.
	$receipt = $submit($body(['lb_use_sticky' => true, 'srctrack' => 90]));
	miscCheck($receipt['srctrack'] === 90 && GatewayLoadBalancing::draft($store->document())['source_tracking_timeout'] === 90, 'Sticky connections use GatewayLoadBalancing.');
	$submit($body(['lb_use_sticky' => false, 'srctrack' => null]));
	miscCheck(GatewayLoadBalancing::draft($store->document())['sticky'] === false && str_contains($store->read(), '<srctrack>90</srctrack>'),
		'Turning sticky off keeps the stored timeout, as the pinned page does.');
	// Gateway monitoring, schedules and the failure and recovery modes.
	$submit($body(['schedule_states' => true, 'keep_failover_states' => true, 'dpinger_dont_add_static_routes' => true, 'skip_rules_gw_down' => false,
		'gw_down_kill_states' => 'all', 'remove_failover_states_default' => 'policy']));
	$xml = $store->read();
	$flag = static fn(string $name): bool => str_contains($xml, "<$name></$name>") || str_contains($xml, "<$name/>");
	miscCheck($flag('schedule_states') && $flag('keep_failover_states') && $flag('dpinger_dont_add_static_routes')
		&& !str_contains($xml, 'skip_rules_gw_down') && str_contains($xml, '<gw_down_kill_states>all</gw_down_kill_states>')
		&& str_contains($xml, '<remove_failover_states_default>policy</remove_failover_states_default>'),
			'The gateway monitoring and schedule options are stored under the pinned elements.');
	$submit($body(['gw_down_kill_states' => 'none', 'remove_failover_states_default' => 'default']));
	miscCheck(!str_contains($store->read(), 'gw_down_kill_states') && !str_contains($store->read(), 'remove_failover_states_default'), 'The defaults are stored as no element.');
	// Proxy: write-only password. Left out keeps it, a value replaces it, a user needs one, empty removes it.
	$submit($body(['proxyurl' => 'proxy2.example.net', 'proxyport' => 8080]));
	miscCheck(str_contains($store->read(), '<proxypass>' . MISC_PASSWORD . '</proxypass>') && str_contains($store->read(), '<proxyurl>proxy2.example.net</proxyurl>'),
		'A save without the password field keeps the saved password.');
	$submit($body(['proxypass' => 'new-secret-value']));
	miscCheck(str_contains($store->read(), '<proxypass>new-secret-value</proxypass>'), 'A submitted password replaces the saved one.');
	$reject(fn() => $submit($body(['proxyuser' => 'svc', 'proxypass' => ''])), 422, 'proxypass');
	$submit($body(['proxyuser' => '', 'proxypass' => '']));
	miscCheck(!str_contains($store->read(), 'proxypass') && !str_contains($store->read(), 'proxyuser') && MiscSettings::view($store->document())['proxypassSet'] === false,
		'An empty password with no user removes both elements.');
	// Everything else is unchanged.
	$saved = $store->document();
	foreach ($untouched as $tag => $bytes) {
		miscCheck($sectionBytes($saved, $tag) === $bytes, "Section $tag stays byte for byte after the page saves.");
	}
	miscCheck(str_contains($store->read(), '<hostname>fw</hostname>'), 'The rest of the system section stays.');
	// A configuration without a system section gets one only when a value is set.
	mkdir($dir . '/bare', 0700);
	$bareStore = new ConfigurationStore($dir . '/bare');
	$bareStore->initialize();
	$bareStore->save('<freesense format="2.0"><other>keep</other></freesense>');
	$bare = ConfigurationDocument::parse($bareStore->read());
	$result = MiscSettings::replace($bare, MiscSettings::view($bare)['revision'], ['proxyurl' => '', 'proxyuser' => '', 'lb_use_sticky' => false, 'schedule_states' => true,
		'keep_failover_states' => false, 'skip_rules_gw_down' => false, 'dpinger_dont_add_static_routes' => false, 'use_mfs_tmpvar' => false,
		'remove_failover_states_default' => 'default', 'gw_down_kill_states' => 'none'], null);
	miscCheck((str_contains($bare->saveXML(), '<system><schedule_states></schedule_states></system>')
		|| str_contains($bare->saveXML(), '<system><schedule_states/></system>')) && $result['view']['schedule_states'] === true,
		'The system section is created when a value is set.');

	// The reader: values, notes and memory, never a secret.
	$reader = new MiscSettingsPage($budget);
	$data = $reader->read($store, $store->document(), MiscSettingsForm::PATH)->packet()['body']['data'];
	// The gateway monitor reads gw_down_kill_states and dpinger_dont_add_static_routes, so they carry no "saved only" note.
	miscCheck(isset($data['revision'], $data['deferred']['keep_failover_states']) && !isset($data['deferred']['use_mfs_tmpvar']) && !isset($data['deferred']['proxyurl']) && !isset($data['deferred']['gw_down_kill_states'])
		&& !isset($data['deferred']['dpinger_dont_add_static_routes']) && $data['held']['harddiskstandby'] === true
		&& $data['memory'] === ['ram' => $gib, 'withSwap' => 2 * $gib] && $data['proxyurl'] === 'proxy2.example.net' && !str_contains(json_encode($data), 'new-secret-value')
		&& !str_contains(json_encode($data), MISC_PASSWORD), 'The reader returns the values and the notes without the password.');
	$schema = MiscSettingsForm::Save->schema();
	miscCheck($schema['maxRequestBytes'] === FormInput::limits($schema)[0] && $schema['fields']['proxypass']['sensitive'] === true
		&& $schema['fields']['proxypass']['required'] === false && MiscSettingsForm::Save->path() === '/api/v1/system/advanced/miscellaneous'
		&& MiscSettingsForm::Save->permission() === ApiPermission::EditAdvancedMisc, 'The command is registered under its page and its password field is sensitive.');
	miscCheck(!array_key_exists('harddiskstandby', $schema['fields']) && !array_key_exists('captiveportalbackup', $schema['fields'])
		&& !array_key_exists('php_memory_limit', $schema['fields']) && !array_key_exists('crypto_hardware', $schema['fields']) && !array_key_exists('powerd_enable', $schema['fields']),
		'The held and Performance fields are not editable here.');

	// Grants and routes.
	$page = 'page-system-advanced-misc';
	miscCheck(ApiPermission::AdvancedMisc->permits([$page], []) && ApiPermission::EditAdvancedMisc->permits([$page], [])
		&& !ApiPermission::EditAdvancedMisc->permits([$page], [], true) && !ApiPermission::EditAdvancedMisc->permits([$page, 'user-config-readonly'], [])
		&& !ApiPermission::AdvancedMisc->permits(['page-system-advanced-network'], [])
		&& ApiPermission::AdvancedMisc->permits([$page], ['system.settings:read']) && !ApiPermission::EditAdvancedMisc->permits([$page], ['system.settings:read'])
		&& !ApiPermission::AdvancedMisc->permits([$page], ['dns:read']), 'The pinned grant, scope and read-only rules govern the page.');
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$secret = str_repeat('D', 43);
	$routeDir = sys_get_temp_dir() . '/fs20-misc-routes-' . bin2hex(random_bytes(8));
	mkdir($routeDir, 0700);
	try {
		$users = ['reader' => [$page], 'plain' => ['page-system-advanced-network']];
		$xml = '<freesense format="2.0"><system><proxypass>' . MISC_PASSWORD . '</proxypass>';
		$keys = '';
		$n = 0;
		foreach ($users as $name => $grants) {
			$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
				. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
			$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
		}
		$routeStore = new ConfigurationStore($routeDir);
		$routeStore->initialize();
		$routeStore->save($xml . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
		$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
		$router = new ManagementRouter($prefix, $routeDir, '', '', 0);
		$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
			$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
			if ($user !== null) {
				$server['HTTP_AUTHORIZATION'] = $bearer($user);
			}
			return $router->dispatch($server)->packet();
		};
		miscCheck(ManagementRoute::resolve('/system/advanced/miscellaneous') === ManagementRoute::Shell
			&& ManagementRoute::resolve('/api/v1/system/advanced/miscellaneous') === ManagementRoute::CatalogData
			&& ManagementRoute::resolve('/assets/system/misc.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
		miscCheck($call('GET', '/system/advanced/miscellaneous')['status'] === 200 && $call('GET', '/assets/system/misc.js')['status'] === 200,
			'The shell and the module need no credential.');
		miscCheck($call('GET', '/api/v1/system/advanced/miscellaneous')['status'] === 401, 'An unauthenticated read answers 401.');
		$denied = $call('GET', '/api/v1/system/advanced/miscellaneous', 'plain');
		miscCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
		$read = $call('GET', '/api/v1/system/advanced/miscellaneous', 'reader');
		miscCheck($read['status'] === 200 && isset($read['body']['data']['revision']) && $read['body']['data']['proxypassSet'] === true
			&& !str_contains(json_encode($read['body']), MISC_PASSWORD), 'The grant reads the page data and the password stays out of it.');
		$put = $call('PUT', MiscSettingsForm::PATH, 'plain', ['HTTP_X_FREESENSE_COMMAND' => 'saveMiscSettings', 'HTTP_ORIGIN' => 'http://127.0.0.1',
			'CONTENT_TYPE' => 'application/json']);
		miscCheck($put['status'] === 403 && !isset($put['body']['data']), 'A write without the grant answers 403.');
		miscCheck(isset(ManagementRouter::systemCommands()['saveMiscSettings']) && !isset(ManagementRouter::systemCommands()['saveGatewayLoadBalancing']),
			'The command is registered with the router and replaces the old load balancing command.');
	} finally {
		array_map('unlink', array_filter(glob($routeDir . '/{,.}*', GLOB_BRACE) ?: [], 'is_file'));
		rmdir($routeDir);
	}
} finally {
	foreach ([$dir . '/bare', $dir] as $remove) {
		array_map('unlink', array_filter(glob($remove . '/{,.}*', GLOB_BRACE) ?: [], 'is_file'));
		@rmdir($remove);
	}
}
echo "Miscellaneous settings checks passed.\n";

