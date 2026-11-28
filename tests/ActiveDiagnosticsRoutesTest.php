<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Diagnostics\StateReset;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Diagnostics\ResetStatesForm;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\Diagnostics\TestPortForm;
use FreeSense\Network\Diagnostics\PortTestDiagnostic;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkActive(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$testPage = 'page-diagnostics-testport';
$resetPage = 'page-diagnostics-resetstate';

// 1. Independent page grants; the write scope, the read-only flag and other grants never substitute.
foreach ([[ApiPermission::RunTestPort,$testPage,'diagnostics.test-port'],[ApiPermission::ResetStates,$resetPage,'diagnostics.reset-states']] as [$permission,$grant,$area]) {
	checkActive($permission->value === $area . ':write' && $permission->scopeArea() === $area, "$area must be a write scope of its own area.");
	checkActive($permission->permits([$grant],[$area . ':write']) && $permission->permits([$grant],[]), "$grant with a write scope must be allowed.");
	checkActive(!$permission->permits([$grant],[$area . ':read']) && !$permission->permits([$grant],[$area . ':write'],true)
		&& !$permission->permits([$grant,'user-config-readonly'],[]) && !$permission->permits(['page-diagnostics-ping'],[]) && !$permission->permits([],[$area . ':write'] ),
		"$area admitted a read scope, a read-only key or another grant.");
}
checkActive(!ApiPermission::RunTestPort->permits([$resetPage],[]) && !ApiPermission::ResetStates->permits([$testPage],[])
	&& !ApiPermission::RunTestPort->permits(['page-diagnostics-ping'],['diagnostics.ping:write']), 'The two pages share a grant.');

// 2. Routes: clean pages, explicit reads and assets.
foreach ([TestPortForm::PAGE,ResetStatesForm::PAGE] as $path) {
	checkActive(ManagementRoute::resolve($path) === ManagementRoute::Shell, "Page $path must open the shell.");
}
checkActive(ManagementRoute::resolve(TestPortForm::PATH) === ManagementRoute::TestPort && ManagementRoute::resolve(ResetStatesForm::PATH) === ManagementRoute::ResetStates
	&& ManagementRoute::TestPort->permission() === ApiPermission::RunTestPort && ManagementRoute::ResetStates->permission() === ApiPermission::ResetStates
	&& ManagementRoute::TestPort->method() === 'GET' && ManagementRoute::ResetStates->method() === 'GET', 'Routes or grants are unregistered.');
foreach ([ManagementRoute::TestPort,ManagementRoute::ResetStates] as $route) {
	try {
		$route->query('x=1');
		throw new LogicException('A diagnostic read accepted a query field.');
	} catch (InvalidArgumentException) {
	}
}
foreach (['/diagnostics/states/reset/x','/diagnostics/test-port/x','/api/v1/diagnostics/states/reset/x'] as $bad) {
	checkActive(ManagementRoute::resolve($bad) === null, "Unregistered path $bad resolved.");
}
$prefix = dirname(__DIR__) . '/src/usr/local';
foreach (['test-port' => ManagementRoute::TestPortScript,'reset-states' => ManagementRoute::ResetStatesScript] as $name => $route) {
	checkActive(ManagementRoute::resolve("/assets/diagnostics/$name.js") === $route && $route->publicFile() === ["www/assets/diagnostics/$name.js",'text/javascript']
		&& $route->permission() === null && is_file("$prefix/www/assets/diagnostics/$name.js"), "Asset $name.js is not an explicit shipped public file.");
}

// 3. Registered commands: write grants, bounded requests, valid descriptors.
$commands = ManagementRouter::systemCommands();
foreach ([TestPortForm::OPERATION => new TestPortForm(),ResetStatesForm::OPERATION => new ResetStatesForm()] as $id => $form) {
	checkActive(($commands[$id] ?? null)?->path() === $form->path() && $commands[$id]::class === $form::class, "$id is not a registered System command.");
	$schema = $form->schema();
	checkActive($schema['method'] === 'PUT' && $schema['encoding'] === 'json' && $schema['path'] === $form->path()
		&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0], "Invalid registration for $id.");
	foreach ($schema['fields'] as $name => $field) {
		checkActive(is_bool($field['required'] ?? null), "Declare whether $id.$name is required.");
		ScalarInput::validateDescriptor($field);
	}
	FormConditions::register($schema['checks'] ?? [], $schema['fields']);
}
checkActive(array_keys(TestPortForm::class === get_class($commands['runTestPort']) ? $commands['runTestPort']->schema()['fields'] : []) === ['host',
	'port','srcport','family','source','showtext']
	&& (new ResetStatesForm())->schema()['confirmation'] === ResetStatesForm::CONFIRMATION, 'Field order or confirmation differs from the page.');

$request = static function (TestPortForm|ResetStatesForm $form, array|string $body, array $server = []) {
	$json = is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR);
	return FormInput::read($server + ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen($json)], $form->schema(), $json);
};
$refuse = static function (TestPortForm|ResetStatesForm $form, array|string $body, int $status, string $field = '', array $server = []) use ($request): void {
	try {
		$request($form, $body, $server);
		throw new RuntimeException('An invalid request was accepted: ' . json_encode($body));
	} catch (FormError $error) {
		checkActive($error->status === $status && ($field === '' || isset($error->fields[$field])), "Expected $status/$field, got {$error->status}: " . json_encode($error->fields));
	}
};
$port = new TestPortForm();
$good = ['host' => 'example.net','port' => 443,'family' => 'ipv4','source' => 'auto','showtext' => false];
checkActive($request($port,$good) === $good && $request($port,$good + ['srcport' => 40000]) === $good + ['srcport' => 40000], 'A valid port test request was changed.');
foreach ([
	[['host' => 'a b'],'host'],[['host' => '-c1'],'host'],[['host' => ''],'host'],[['host' => str_repeat('a',254)],'host'],[['host' => '::1'],'host'],
	[['port' => 0],'port'],[['port' => 65536],'port'],[['port' => '443'],'port'],[['port' => 1.5],'port'],
	[['srcport' => 0],'srcport'],[['srcport' => 70000],'srcport'],[['family' => 'any'],'family'],[['showtext' => 'yes'],'showtext'],[['showtext' => 1],'showtext'],
] as [$change,$field]) {
	$refuse($port,$change + $good,422,$field);
}
foreach (['port','family','showtext','host'] as $missing) {
	$refuse($port,array_diff_key($good,[$missing => 1]),422,$missing);
}
$refuse($port,$good + ['extra' => 1],422);
$refuse($port,'[]',400);
$refuse($port,$good,415,'',['CONTENT_TYPE' => 'text/plain']);
$refuse($port,$good,413,'',['CONTENT_LENGTH' => (string)($port->schema()['maxRequestBytes'] + 1)]);
$reset = new ResetStatesForm();
$resetGood = ['statetable' => true,'sourcetracking' => false,'confirm' => true];
checkActive($request($reset,$resetGood) === $resetGood, 'A valid reset request was changed.');
foreach (['statetable','sourcetracking','confirm'] as $field) {
	$refuse($reset,array_diff_key($resetGood,[$field => 1]),422,$field);
	$refuse($reset,[$field => 'yes'] + $resetGood,422,$field);
}
$refuse($reset,$resetGood + ['extra' => 1],422);

// 4. execute(): authorize under the lock first, validated values only, public errors without native detail.
$directory = sys_get_temp_dir() . '/fs-diag-active-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('N', 43);
	$configuration = static fn (string $grants, string $scope, string $system = ''): string => '<freesense format="2.0"><system><user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv>' . implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", explode(' ', $grants)))
		. '</user>' . $system . '</system><restapi><enable/><apitoken><username>tester</username><id>000000000001</id><scopes>' . $scope
		. '</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	$store->save($configuration($testPage . ' ' . $resetPage,'diagnostics.test-port:write diagnostics.reset-states:write'));
	$allow = static fn (DOMDocument $doc): bool => true;
	$denied = 0;
	$deny = static function (DOMDocument $doc) use (&$denied): void {
		$denied++;
		throw new FormError(403,'forbidden','Access changed. Sign in again.');
	};

	$probes = [];
	$probe = new PortTestDiagnostic(static function (array $argv, int $max) use (&$probes): CommandOutput {
		$probes[] = $argv;
		return new CommandOutput(0,"banner\r\n");
	});
	$form = new TestPortForm(diagnostic: $probe);
	$result = $form->execute($store,['showtext' => true,'srcport' => 40000] + $good,$allow);
	checkActive($result === ['ok' => true,'timed_out' => false,'oversized' => false,'output' => 'banner']
		&& $probes === [['/usr/bin/timeout','-k','1','13','/usr/bin/nc','-w','10','-4','-p','40000','--','example.net','443']], 'The port test ran the wrong command or leaked fields.');
	$probes = [];
	try {
		$form->execute($store,$good,$deny);
		throw new LogicException('A withdrawn grant still tested a port.');
	} catch (FormError $error) {
		checkActive($error->status === 403 && $denied === 1 && $probes === [], 'The grant was not rechecked before the connection.');
	}
	foreach ([['host','::1'],['source','lan/192.0.2.9'],['host','224.0.0.1'],['port',0]] as [$field,$value]) {
		try {
			$form->execute($store,[$field => $value] + $good,$allow);
			throw new LogicException("Unexpected acceptance for $field.");
		} catch (FormError $error) {
			checkActive($error->status === 422 && isset($error->fields[$field]), "The $field refusal must sit on its field.");
		}
	}
	checkActive($probes === [], 'A refused port test launched a process.');

	$flushes = [];
	$state = new ResetStatesForm(new StateReset(static function (array $argv, int $max) use (&$flushes): CommandOutput {
		$flushes[] = $argv[array_key_last($argv)];
		return new CommandOutput(count($flushes) === 99 ? 1 : 0,'');
	}));
	$sticky = $configuration($resetPage,'diagnostics.reset-states:write','<lb_use_sticky/>');
	checkActive($state->execute($store,$resetGood,$allow) === ['states' => true,'sources' => false,'message' => 'The state table has been flushed successfully.']
		&& $flushes === ['states'], 'The state reset ran the wrong command or message.');
	$flushes = [];
	foreach ([[['statetable' => false,'sourcetracking' => true],'sourcetracking'],[['statetable' => false,'sourcetracking' => false],'statetable'],
		[['confirm' => false],'confirm']] as [$change,$field]) {
		try {
			$state->execute($store,$change + $resetGood,$allow);
			throw new LogicException('Unexpected acceptance of ' . json_encode($change));
		} catch (FormError $error) {
			checkActive($error->status === 422 && isset($error->fields[$field]), "The $field refusal must sit on its field.");
		}
	}
	try {
		$state->execute($store,$resetGood,$deny);
		throw new LogicException('A withdrawn grant still reset the states.');
	} catch (FormError $error) {
		checkActive($error->status === 403, 'Revocation must answer 403.');
	}
	checkActive($flushes === [], 'A refused reset ran pfctl.');
	$store->save($sticky);
	$both = $state->execute($store,['sourcetracking' => true] + $resetGood,$allow);
	checkActive($both['sources'] === true && $both['message'] === 'The state table has been flushed successfully. The source tracking table has been flushed successfully.'
		&& $flushes === ['states','Sources'], 'Source tracking reset with sticky connections failed.');
	$failing = new ResetStatesForm(new StateReset(static fn (array $argv, int $max): CommandOutput => new CommandOutput(end($argv) === 'states' ? 1 : 0,'pfctl: /dev/pf secret')));
	try {
		$failing->execute($store,['sourcetracking' => true] + $resetGood,$allow);
		throw new LogicException('A failed flush was reported as success.');
	} catch (FormError $error) {
		checkActive($error->status === 503 && $error->reason === 'reset_failed' && !str_contains($error->getMessage(),'pfctl') && !str_contains($error->getMessage(),'secret')
			&& $error->getMessage() === 'The state table could not be flushed. The source tracking table was flushed.', 'A native failure must be reported without diagnostics.');
	}

	// 5. Router: authenticate and authorize before anything runs; reads carry only the draft.
	$router = new ManagementRouter($prefix, $directory, '', '', 0);
	$call = static function (string $method, string $uri, array $extra = []) use ($router, $secret): array {
		return $router->dispatch(array_merge(['HTTP_HOST' => '127.0.0.1:8080','SERVER_PORT' => 8080,'REMOTE_ADDR' => '127.0.0.1',
			'REQUEST_METHOD' => $method,'REQUEST_URI' => $uri,'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret], $extra))->packet();
	};
	$read = $call('GET',ResetStatesForm::PATH);
	checkActive($read['status'] === 200 && $read['body']['data'] === ['sourceTracking' => true], 'The reset page must offer source tracking with sticky connections.');
	$store->save($configuration($resetPage . ' ' . $testPage,'diagnostics.reset-states:write diagnostics.test-port:write'));
	checkActive($call('GET',ResetStatesForm::PATH)['body']['data'] === ['sourceTracking' => false], 'The reset page offered source tracking without sticky connections.');
	$draft = $call('GET',TestPortForm::PATH);
	checkActive($draft['status'] === 200 && $draft['body']['data']['values'] === ['family' => 'ipv4','showtext' => false], 'The test port draft differs.');
	foreach ([TestPortForm::PAGE,ResetStatesForm::PAGE] as $path) {
		checkActive($call('GET',$path)['status'] === 200, 'The page URL must open the shell.');
	}
	checkActive($call('GET',TestPortForm::PATH . '?x=1')['status'] === 400
		&& $call('GET',ResetStatesForm::PATH,['REQUEST_METHOD' => 'POST'])['status'] === 405, 'Reads must refuse queries and other methods.');
	foreach ([[$configuration($testPage,'diagnostics.test-port:write'),'no reset grant'],[$configuration($resetPage,'diagnostics.test-port:write'),'wrong scope'],
		[$configuration($resetPage,'diagnostics.reset-states:read'),'read scope'],
			[$configuration('page-diagnostics-ping','diagnostics.reset-states:write'),'other grant']] as [$xml,$why]) {
		$store->save($xml);
		checkActive($call('GET',ResetStatesForm::PATH)['status'] === 403 && $call('PUT',ResetStatesForm::PATH)['status'] === 403, "Reset States admitted $why.");
	}
	foreach ([[$configuration($resetPage,'diagnostics.test-port:write'),'no test port grant'],[$configuration($testPage,'diagnostics.test-port:read'),'read scope']] as [$xml,$why]) {
		$store->save($xml);
		checkActive($call('PUT',TestPortForm::PATH)['status'] === 403, "Test Port admitted $why.");
	}
	$store->save($configuration($testPage,'diagnostics.test-port:write'));
	$session = $call('GET','/api/v1/session');
	checkActive(($session['body']['data']['permissions']['testPort'] ?? false) === true
		&& !isset($session['body']['data']['permissions']['resetStates']), 'Menu permissions must follow the grants.');
} finally {
	foreach (glob($directory . '/*') ?: [] as $file) {
		if (is_file($file)) unlink($file);
	}
	@rmdir($directory);
}
echo "Test Port and Reset States grants, routes, requests, locked authorization and error mapping passed.\n";
