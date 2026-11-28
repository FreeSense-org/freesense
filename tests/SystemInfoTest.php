<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Native\SystemInfo;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkInfo(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/* A fake helper: a shell script that answers like the real binary. */
function fakeHelper(string $version, string $body, int $code = 0): string {
	$path = tempnam(sys_get_temp_dir(), 'fsinfo');
	file_put_contents($path, "#!/bin/sh\nif [ \"\$1\" = --version ]; then echo " . $version . "; exit 0; fi\nprintf '%s\\n' '" . $body . "'\nexit " . $code . "\n");
	chmod($path, 0700);
	return $path;
}

/* Windows has no /bin/sh; the fake-helper cases run where the platform can execute them. */
$portable = DIRECTORY_SEPARATOR === '/';
$info = new SystemInfo(fakeHelper('1', '{"name":"hw.ncpu","value":4}'));
foreach (['HW.ncpu', '%desc', 'dev.em.0.%', 'dev.%em.0.x', 'dev.em.0.%desc.x', 'hw ncpu', "hw.ncpu\n", '../x', '', str_repeat('a', 65), '-n'] as $bad) {
	try { $info->sysctl($bad); throw new RuntimeException('Accepted a bad name.'); } catch (InvalidArgumentException) {}
}
if ($portable) {
	checkInfo($info->sysctl('hw.ncpu') === 4, 'Numeric value');
	try { (new SystemInfo(fakeHelper('1', '{"name":"other","value":1}')))->sysctl('hw.ncpu');
		throw new RuntimeException('Accepted a mismatched name.'); } catch (RuntimeException $e) {
		checkInfo($e->getMessage() === 'Unexpected system value reply.', 'Name mismatch'); }
	try { (new SystemInfo(fakeHelper('2', '{}')))->uptime(); throw new RuntimeException('Accepted another ABI.');
		} catch (RuntimeException $e) { checkInfo(str_contains($e->getMessage(), 'does not match'), 'ABI handshake'); }
	try { (new SystemInfo(fakeHelper('1', '{}', 1)))->uptime(); throw new RuntimeException('Accepted failure.');
		} catch (RuntimeException $e) { checkInfo(str_contains($e->getMessage(), 'refused'), 'Exit code'); }
	try { (new SystemInfo(fakeHelper('1', 'not json')))->uptime(); throw new RuntimeException('Accepted bad json.');
		} catch (RuntimeException $e) { checkInfo(str_contains($e->getMessage(), 'invalid data'), 'Bad JSON'); }
	checkInfo((new SystemInfo(fakeHelper('1', '{"boot":10,"seconds":20}')))->uptime() === ['boot' => 10, 'seconds' => 20], 'Uptime');
	checkInfo((new SystemInfo(fakeHelper('1', '{"one":0.5,"five":1,"fifteen":2.25}')))->loadAverage()['five'] === 1.0, 'Load');
	try { (new SystemInfo(fakeHelper('1', '{"boot":"x","seconds":1}')))->uptime(); throw new RuntimeException('Accepted a wrong type.'); } catch (RuntimeException) {}
	checkInfo(count((new SystemInfo(fakeHelper('1', '[{"name":"em0"},{"name":"lo0"}]')))->interfaces()) === 2, 'Interface rows');
	try { (new SystemInfo(fakeHelper('1', '{"name":"em0"}')))->interfaces(); throw new RuntimeException('Accepted a non-list.'); } catch (RuntimeException) {}
	$memory = (new SystemInfo(fakeHelper('1', '{"physical":1,"pagesize":4096,"pages":{"free":2},"swap":{"devices":1,"pages":3,"used":1}}')))->memory();
	checkInfo($memory['pages'] === ['free' => 2] && $memory['swap']['used'] === 1, 'Memory');
}

/* Arrays, timevals and the kernel environment. */
foreach (['', 'SMBIOS.x', "smbios.x
", 'smbios x', str_repeat('a', 65)] as $badKenv) {
	try { $info->kenv($badKenv); throw new RuntimeException('Accepted a bad kenv name.'); } catch (InvalidArgumentException) {}
}
if ($portable) {
	checkInfo((new SystemInfo(fakeHelper('1', '{"name":"kern.cp_time","value":[1,2,3]}')))->sysctl('kern.cp_time') === [1, 2, 3], 'Array sysctl');
	checkInfo((new SystemInfo(fakeHelper('1', '{"name":"kern.boottime","value":{"sec":5,"usec":6}}')))->sysctl('kern.boottime') === ['sec' => 5, 'usec' => 6], 'Timeval sysctl');
	try { (new SystemInfo(fakeHelper('1', '{"name":"kern.x","value":{"a":1}}')))->sysctl('kern.x');
		throw new RuntimeException('Accepted an object value.'); } catch (RuntimeException $e) {
		checkInfo($e->getMessage() === 'Unexpected system value reply.', 'Object value'); }
	try { (new SystemInfo(fakeHelper('1', '{"name":"kern.x","value":[1,"a"]}')))->sysctl('kern.x'); throw new RuntimeException('Accepted a mixed list.'); } catch (RuntimeException) {}
	checkInfo((new SystemInfo(fakeHelper('1', '{"name":"smbios.bios.vendor","value":"V"}')))->kenv('smbios.bios.vendor') === 'V', 'Kenv');
	checkInfo((new SystemInfo(fakeHelper('1', '{}', 1)))->kenvOrNull('efi-version') === null, 'Missing kenv');
	$tree =
		(
		new SystemInfo(
		fakeHelper('1', '[{"name":"dev.em.0.%desc","value":"Intel"},{"name":"dev.em.0.wake","value":0},{"name":"dev.em.0.x","value":[1,2]}]')))
		->sysctlTree('dev.em.0');
	checkInfo($tree === ['dev.em.0.%desc' => 'Intel', 'dev.em.0.wake' => 0, 'dev.em.0.x' => [1, 2]], 'Sysctl tree rows');
	checkInfo((new SystemInfo(fakeHelper('1', '[]')))->sysctlTree('dev.em.9') === [], 'Empty sysctl tree');
	try { (new SystemInfo(fakeHelper('1', '[{"name":"a","value":{"a":1}}]')))->sysctlTree('dev.em.0');
		throw new RuntimeException('Accepted an object tree value.');
		} catch (RuntimeException $e) { checkInfo($e->getMessage() === 'Unexpected system value reply.', 'Tree object value'); }
	try { (new SystemInfo(fakeHelper('1', '[{"value":1}]')))->sysctlTree('dev.em.0'); throw new RuntimeException('Accepted a nameless tree row.'); } catch (RuntimeException) {}
	try { (new SystemInfo(fakeHelper('1', '[]', 1)))->sysctlTree('dev.em.0'); throw new RuntimeException('Accepted a failing helper.'); } catch (RuntimeException) {}
}
foreach (['', 'Dev', '1dev', 'dev.em.0;id', "dev\n", 'dev em', '$(id)', str_repeat('a', 65)] as $badPrefix) {
	try { $info->sysctlTree($badPrefix); throw new RuntimeException('Accepted a bad tree prefix.'); } catch (InvalidArgumentException) {}
}

/* Packet filter facts. */
foreach (['', 'a b', 'a/b', str_repeat('a', 32), "t
"] as $badTable) {
	try { $info->pfTable($badTable); throw new RuntimeException('Accepted a bad table name.'); } catch (InvalidArgumentException) {}
}
foreach ([0, -1, 50001] as $badLimit) {
	try { $info->pfStates($badLimit); throw new RuntimeException('Accepted a bad state limit.'); } catch (InvalidArgumentException) {}
}
if ($portable) {
	checkInfo((new SystemInfo(fakeHelper('1', '{"running":true,"counters":{"match":1},"traffic":{}}')))->pfStatus()['running'] === true, 'Pf status');
	try { (new SystemInfo(fakeHelper('1', '{"running":"yes","counters":{},"traffic":{}}')))->pfStatus();
		throw new RuntimeException('Accepted a bad status.'); } catch (RuntimeException) {}
	checkInfo((new SystemInfo(fakeHelper('1', '{"states":[{"id":1}],"total":3,"truncated":true}')))->pfStates(1)['total'] === 3, 'Pf states');
	try { (new SystemInfo(fakeHelper('1', '{"states":{"a":1},"total":1,"truncated":false}')))->pfStates();
		throw new RuntimeException('Accepted a bad state list.'); } catch (RuntimeException) {}
	checkInfo(count((new SystemInfo(fakeHelper('1', '[{"address":"10.0.0.1","prefix":32,"not":false}]')))->pfTable('badhosts')) === 1, 'Pf table');
	checkInfo(count((new SystemInfo(fakeHelper('1', '[]')))->pfTables()) === 0, 'Pf tables');
	checkInfo((new SystemInfo(fakeHelper('1', '[{"name":"states","limit":100000}]')))->pfLimits()[0]['limit'] === 100000, 'Pf limits');
	try { (new SystemInfo(fakeHelper('1', '[{"name":"states","limit":"x"}]')))->pfLimits(); throw new RuntimeException('Accepted a bad limit row.');
		} catch (RuntimeException $e) { checkInfo($e->getMessage() === 'Unexpected packet filter reply.', 'Pf limits row'); }
	checkInfo((new SystemInfo(fakeHelper('1', '[{"name":"tcp.first","value":120,"unit":"seconds","text":"120s"}]')))->pfTimeouts()[0]['text'] === '120s', 'Pf timeouts');
	try { (new SystemInfo(fakeHelper('1', '[{"name":"tcp.first","value":"120","unit":"seconds","text":"120s"}]')))->pfTimeouts();
		throw new RuntimeException('Accepted a bad timeout row.'); } catch (RuntimeException) {}
	$iface = '{"name":"em0","flags":["refs"],"cleared":1,"references":2,"stats":{"4":{}}}';
	checkInfo((new SystemInfo(fakeHelper('1', "[$iface]")))->pfInterfaces('em0')[0]['references'] === 2, 'Pf interfaces');
	checkInfo(count((new SystemInfo(fakeHelper('1', "[$iface,$iface]")))->pfInterfaces()) === 2, 'Pf interfaces all');
	try { (new SystemInfo(fakeHelper('1', '[{"name":"em0","flags":{"a":1},"cleared":1,"references":2,"stats":{}}]')))->pfInterfaces();
		throw new RuntimeException('Accepted a bad interface row.'); } catch (RuntimeException) {}
	$rule =
		'{"ruleset":"filter","number":0,"action":"pass","label":"","labels":[],"anchor":"","evaluations":1,"packets":2,"bytes":3,"states":0,"state_creations":0,"source":{},"destination":{},"rule":"pass all"}';
	checkInfo((new SystemInfo(fakeHelper('1', "[$rule]")))->pfRules()[0]['rule'] === 'pass all', 'Pf rules');
	try { (new SystemInfo(fakeHelper('1', '[{"number":0}]')))->pfRules(); throw new RuntimeException('Accepted a short rule row.'); } catch (RuntimeException) {}
	$label = '{"label":"ssh","evaluations":1,"packets":0,"bytes":0,"packets_in":0,"bytes_in":0,"packets_out":0,"bytes_out":0,"states":0,"creations":0}';
	checkInfo((new SystemInfo(fakeHelper('1', "[$label]")))->pfLabels()[0]['label'] === 'ssh', 'Pf labels');
	try { (new SystemInfo(fakeHelper('1', '{"label":"ssh"}')))->pfLabels(); throw new RuntimeException('Accepted an object for labels.'); } catch (RuntimeException) {}
	$node = '{"source":"192.0.2.1","destination":"0.0.0.0","family":"inet","states":1,"connections":1,"rule":0,"rate":{"count":0}}';
	checkInfo((new SystemInfo(fakeHelper('1', "[$node]")))->pfSources()[0]['states'] === 1, 'Pf sources');
	try { (new SystemInfo(fakeHelper('1', '[{"source":"192.0.2.1"}]')))->pfSources(); throw new RuntimeException('Accepted a short source row.'); } catch (RuntimeException) {}
	checkInfo((new SystemInfo(fakeHelper('1', '[]')))->pfQueues() === [], 'Pf queues empty');
	checkInfo((new SystemInfo(fakeHelper('1', '[{"name":"q","interface":"em0","bandwidth":1000}]')))->pfQueues()[0]['name'] === 'q', 'Pf queues');
	try { (new SystemInfo(fakeHelper('1', '[{"name":"q"}]', 1)))->pfQueues(); throw new RuntimeException('Accepted a failing helper.'); } catch (RuntimeException) {}
	checkInfo((new SystemInfo(fakeHelper('1', '[]')))->pfAnchors() === [] && (new SystemInfo(fakeHelper('1', '["x","ey"]')))->pfAnchors() === ['x', 'ey'], 'Pf anchors');
	foreach (['[1]', '[""]', '{"a":"x"}', '[["x"]]'] as $badAnchors) {
		try { (new SystemInfo(fakeHelper('1', $badAnchors)))->pfAnchors(); throw new RuntimeException('Accepted bad anchors.'); } catch (RuntimeException) {}
	}
	try { (new SystemInfo(fakeHelper('1', '["x"]', 1)))->pfAnchors(); throw new RuntimeException('Accepted a failing helper.'); } catch (RuntimeException) {}
	$ethRow =
		'{"number":0,"action":"pass","direction":"in","quick":false,"interface":"em0","interface_not":false,"protocol":2048,"label":"l1","labels":["l1"],"anchor":"","evaluations":1,"packets":0,"bytes":0}';
	checkInfo((new SystemInfo(fakeHelper('1', '[]')))->pfEthernet() === [] && (new SystemInfo(fakeHelper('1', "[$ethRow]")))->pfEthernet()[0]['label'] === 'l1', 'Pf ethernet');
	try { (new SystemInfo(fakeHelper('1', '[{"number":0,"action":"pass"}]')))->pfEthernet();
		throw new RuntimeException('Accepted a partial Ethernet row.'); } catch (RuntimeException) {}
	try { (new SystemInfo(fakeHelper('1', "[$ethRow]", 1)))->pfEthernet(); throw new RuntimeException('Accepted a failing helper.'); } catch (RuntimeException) {}
}
foreach (['', 'Em0', '0em', 'em0;id', 'em 0', "em0\n", 'em0/x', str_repeat('a', 16), '-em0'] as $badInterface) {
	try { $info->pfInterfaces($badInterface); throw new RuntimeException('Accepted a bad interface name.'); } catch (InvalidArgumentException) {}
}

/* The test double implements the same interface and keeps its call log. */
require_once __DIR__ . '/FakePfFacts.php';
$fakePf = new FakePfFacts();
$fakePf->interfaces = [['name' => 'em0'], ['name' => 'em1']];
$fakePf->limits = [['name' => 'states', 'limit' => 5]];
checkInfo($fakePf instanceof FreeSense\System\Native\PfFacts && count($fakePf->pfInterfaces('em1')) === 1 && $fakePf->pfLimits()[0]['limit'] === 5
	&& $fakePf->pfRules() === [] && $fakePf->pfLabels() === [] && $fakePf->pfSources() === [] && $fakePf->pfQueues() === []
		&& $fakePf->pfTimeouts() === [] && $fakePf->pfAnchors() === [] && $fakePf->pfEthernet() === []
	&& $fakePf->asked === ['pfInterfaces:em1', 'pfLimits', 'pfRules', 'pfLabels', 'pfSources', 'pfQueues', 'pfTimeouts', 'pfAnchors', 'pfEthernet'], 'Fake pf facts');
$fakePf->fail = true;
try { $fakePf->pfRules(); throw new RuntimeException('Fake did not fail.');
	} catch (RuntimeException $e) { checkInfo($e->getMessage() === 'The system query was refused or failed.', 'Fake pf failure'); }

/* Network and process queries: argument validation never reaches the helper. */
foreach ([['routes', 'ip'], ['routes', 'inet', 256], ['routes', 'inet', -1], ['neighbours', 'unix'], ['sockets', 'ipx'], ['sockets', "inet
"]] as $bad) {
	try { $info->{array_shift($bad)}(...$bad); throw new RuntimeException('Accepted a bad argument.'); } catch (InvalidArgumentException) {}
}
foreach (['/etc/passwd', '/var/../etc/passwd', '/var//log/x', '/var/log/', '/tmp/a b', '/var/log/x;id', "/var/log/x
", '/var/' . str_repeat('a', 200), 'var/log/x'] as $badPath) {
	try { $info->holders($badPath); throw new RuntimeException('Accepted a bad holder path.'); } catch (InvalidArgumentException) {}
}
foreach (['/var/log/messages', '/tmp/x.pid', '/etc/x.pid', '/var/run/../x'] as $badPid) {
	try { $info->pidfile($badPid); throw new RuntimeException('Accepted a bad pidfile path.'); } catch (InvalidArgumentException) {}
}
if ($portable) {
	checkInfo((new SystemInfo(fakeHelper('1', '{"exists":false}')))->pidfile('/var/run/x.pid') === null, 'Missing pidfile');
	checkInfo((new SystemInfo(fakeHelper('1', '{"exists":true,"pid":12,"locked":true,"uid":0}')))
		->pidfile('/var/run/x.pid') === ['pid' => 12, 'locked' => true, 'uid' => 0], 'Pidfile');
	try { (new SystemInfo(fakeHelper('1', '{"exists":true,"pid":12,"locked":"yes","uid":0}')))->pidfile('/var/run/x.pid');
		throw new RuntimeException('Accepted a bad pidfile reply.'); } catch (RuntimeException) {}
	checkInfo(count((new SystemInfo(fakeHelper('1', '[{"destination":"10.0.0.0","prefix":8}]')))->routes('inet', 0)) === 1, 'Routes');
	checkInfo(count((new SystemInfo(fakeHelper('1', '[]')))->sockets('unix')) === 0, 'Sockets');
	checkInfo((new SystemInfo(fakeHelper('1', '[{"pid":1,"args":["init"]}]')))->processes()[0]['pid'] === 1, 'Processes');
}
try { (new SystemInfo('/nonexistent/helper'))->uptime(); throw new RuntimeException('Accepted a missing helper.'); } catch (RuntimeException) {}

/* Live check against the real helper when the platform has it. */
if (is_executable(SystemInfo::HELPER)) {
	$real = new SystemInfo();
	checkInfo($real->sysctl('hw.ncpu') > 0 && $real->uptime()['seconds'] >= 0 && $real->interfaces() !== [], 'Real helper');
	foreach (['inet', 'inet6'] as $family) {
		checkInfo(is_array($real->routes($family)) && is_array($real->neighbours($family)) && is_array($real->sockets($family)), 'Real network facts');
	}
	checkInfo(is_array($real->sockets('unix')), 'Real unix sockets');
	$self = array_values(array_filter($real->processes(), static fn(array $p): bool => $p['pid'] === getmypid()));
	checkInfo(count($self) === 1 && $self[0]['args'] !== [], 'Own process listed');
	checkInfo($real->pidfile('/var/run/freesense-no-such-pidfile.pid') === null, 'Real missing pidfile');
	checkInfo($real->holders('/var/log/messages') !== null, 'Real holders');
	checkInfo(is_array($real->sysctl('kern.cp_time')) && is_int($real->sysctl('kern.boottime')['sec']) && is_int($real->sysctl('net.fibs')), 'Real structured sysctl');
	checkInfo($real->kenvOrNull('smbios.bios.vendor') === null || is_string($real->kenvOrNull('smbios.bios.vendor')), 'Real kenv');
	checkInfo($real->kenvOrNull('kernelname') === null, 'Real kenv allow-list');
	if (file_exists('/dev/pf')) {
		checkInfo(is_bool($real->pfStatus()['running']) && is_array($real->pfTables()) && is_int($real->pfStates(10)['total']), 'Real packet filter facts');
		$limits = array_column($real->pfLimits(), 'limit', 'name');
		checkInfo(($limits['states'] ?? 0) > 0 && isset($limits['src-nodes'], $limits['frags'], $limits['table-entries']), 'Real pf limits');
		$timeouts = array_column($real->pfTimeouts(), 'value', 'name');
		checkInfo(($timeouts['tcp.established'] ?? 0) > 0 && isset($timeouts['interval'], $timeouts['adaptive.start']), 'Real pf timeouts');
		$all = array_column($real->pfInterfaces(), null, 'name');
		checkInfo(isset($all['all'], $all['lo0']) && is_int($all['lo0']['stats']['4']['inpass']['packets']), 'Real pf interfaces');
		checkInfo(count($real->pfInterfaces('lo0')) === 1 && $real->pfInterfaces('lo0')[0]['name'] === 'lo0', 'Real pf interface filter');
		checkInfo(is_array($real->pfRules()) && is_array($real->pfLabels()) && is_array($real->pfSources()) && is_array($real->pfQueues()), 'Real pf rules, labels, sources, queues');
		checkInfo(is_array($real->pfAnchors()) && is_array($real->pfEthernet())
			&& preg_match('/\A0x[0-9a-f]{32}\z/D', (string)($real->pfStatus()['checksum'] ?? '')) === 1, 'Real pf anchors, Ethernet rules, checksum');
	}
	foreach (['dev.em.0', 'dev.em.0.iflib', 'dev.cpu.0', 'kern.ipc'] as $prefix) {
		$tree = $real->sysctlTree($prefix);
		foreach (array_keys($tree) as $name) {
			checkInfo($name === $prefix || str_starts_with((string)$name, $prefix . '.'), "Tree name $name");
		}
		checkInfo($tree !== [] || str_starts_with($prefix, 'dev.em'), "Tree $prefix is empty");
	}
	checkInfo($real->sysctlTree('hw.ncpu') === ['hw.ncpu' => $real->sysctl('hw.ncpu')], 'Tree of one leaf');
	try { $real->sysctlTree('kern.hostid'); throw new RuntimeException('Real tree leaked a denied prefix.'); } catch (RuntimeException) {}
	try { $real->sysctl('kern.hostuuid'); throw new RuntimeException('Real helper leaked a denied value.'); } catch (RuntimeException) {}
}
echo "System info tests passed.\n";
