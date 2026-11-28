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
use FreeSense\Http\Update\UpdateSettingsForm;
use FreeSense\Http\Update\UpdateSettingsPage;
use FreeSense\System\Update\UpdateChannel;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateSettings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function updCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function updSection(DOMDocument $d, string $tag): string {
	return $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
}

// 1. Channel names: a stored name, an old repository path, an unknown value.
updCheck(UpdateChannel::fromStored('testing') === UpdateChannel::Testing && UpdateChannel::fromStored('devel') === UpdateChannel::Development
	&& UpdateChannel::fromStored('/usr/local/etc/pkg/repos/FreeSense-repo-testing.conf') === UpdateChannel::Testing
	&& UpdateChannel::fromStored('FreeSense-repo-devel') === UpdateChannel::Development, 'A name or an old repository path selects its channel.');
updCheck(UpdateChannel::fromStored(null) === UpdateChannel::Stable && UpdateChannel::fromStored('') === UpdateChannel::Stable
	&& UpdateChannel::fromStored('nightly') === UpdateChannel::Stable && UpdateChannel::fromStored('../../etc/passwd') === UpdateChannel::Stable, 'An unknown channel means Stable.');
updCheck(UpdateChannel::Stable->warning() === null && str_starts_with((string)UpdateChannel::Testing->warning(), 'Testing installs nightly builds'),
	'Testing carries the pinned warning.');

// 2. Read from a 1.2 configuration; GitSync stays out of the model.
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname><pkg_repo_conf_path>/usr/local/etc/pkg/repos/FreeSense-repo-testing.conf</pkg_repo_conf_path>'
	. '<firmware><disablecheck/></firmware><gitsync><repositoryurl>https://example.invalid/x.git</repositoryurl><branch>main</branch><dryrun/></gitsync></system>'
	. '<interfaces><wan><if>em0</if></wan></interfaces><filter><rule><tracker>1</tracker></rule></filter></freesense>';
$doc = ConfigurationDocument::parse($fixture);
$read = UpdateSettings::read($doc);
updCheck($read->channel === UpdateChannel::Testing && $read->checkDisabled === true, 'The 1.2 channel path and flag are read.');
$bare = UpdateSettings::read(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'));
updCheck($bare->channel === UpdateChannel::Stable && $bare->checkDisabled === false, 'Absent settings read as Stable with the check on.');
$draft = UpdateSettings::draft($doc);
updCheck(strlen($draft['revision']) === 64 && $draft['fwbranch'] === 'testing' && $draft['disablecheck'] === true, 'The draft carries a revision and the values.');

// 3. Save: only the owned elements change, everything else is byte identical.
$catalog = UpdateChannelCatalog::standard();
$before = [];
foreach (['interfaces', 'filter'] as $tag) {
	$before[$tag] = updSection($doc, $tag);
}
$gitBefore = (string)$doc->saveXML((new DOMXPath($doc))->query('/freesense/system/gitsync')->item(0));
$hostBefore = (string)$doc->saveXML((new DOMXPath($doc))->query('/freesense/system/hostname')->item(0));
$saved = UpdateSettings::replace($doc, $draft['revision'], ['fwbranch' => 'stable', 'disablecheck' => false], $catalog);
updCheck($saved['fwbranch'] === 'stable' && $saved['disablecheck'] === false && $saved['revision'] !== $draft['revision'], 'Save returns the new draft.');
$reloaded = ConfigurationDocument::parse($doc->saveXML());
foreach ($before as $tag => $bytes) {
	updCheck(updSection($reloaded, $tag) === $bytes, "Section $tag stays byte identical.");
}
updCheck($reloaded->saveXML((new DOMXPath($reloaded))->query('/freesense/system/gitsync')->item(0)) === $gitBefore
	&& $reloaded->saveXML((new DOMXPath($reloaded))->query('/freesense/system/hostname')->item(0)) === $hostBefore, 'GitSync and the other system elements are untouched.');
updCheck((new DOMXPath($reloaded))->query('/freesense/system/firmware')->length === 0, 'An emptied firmware container is removed, as before.');
updCheck((new DOMXPath($reloaded))->query('/freesense/system/pkg_repo_conf_path')->item(0)->textContent === 'stable', 'The channel is stored as its name.');
$on = UpdateSettings::replace($doc, $saved['revision'], ['fwbranch' => 'devel', 'disablecheck' => true], $catalog);
updCheck($on['fwbranch'] === 'devel' && $on['disablecheck'] === true
	&& preg_match('#<firmware><disablecheck(?:/>|></disablecheck>)</firmware>#', $doc->saveXML()) === 1, 'Turning the check off stores the flag.');
updCheck(UpdateSettings::replace($doc, $on['revision'], ['fwbranch' => 'devel', 'disablecheck' => true], $catalog)['revision'] === $on['revision'],
	'Saving the same values changes nothing.');

// A firmware container with other children survives.
$other = ConfigurationDocument::parse('<freesense format="2.0"><system><firmware><disablecheck/><keep>1</keep></firmware></system></freesense>');
UpdateSettings::replace($other, UpdateSettings::draft($other)['revision'], ['fwbranch' => 'stable', 'disablecheck' => false], $catalog);
updCheck(str_contains($other->saveXML(), '<firmware><keep>1</keep></firmware>'), 'Other firmware children are kept.');
// A configuration without a system section gets one.
$none = ConfigurationDocument::parse('<freesense format="2.0"><other>keep</other></freesense>');
UpdateSettings::replace($none, UpdateSettings::draft($none)['revision'], ['fwbranch' => 'testing', 'disablecheck' => true], $catalog);
updCheck(str_contains($none->saveXML(), '<pkg_repo_conf_path>testing</pkg_repo_conf_path>') && str_contains($none->saveXML(), '<other>keep</other>'),
	'The system section is created when needed.');

// 4. Refusals.
foreach ([['nightly', 'fwbranch'], ['', 'fwbranch'], ['../stable', 'fwbranch']] as [$value, $field]) {
	try {
		UpdateSettings::replace($doc, UpdateSettings::draft($doc)['revision'], ['fwbranch' => $value, 'disablecheck' => false], $catalog);
		throw new RuntimeException("The channel '$value' must be refused.");
	} catch (InvalidField $error) {
		updCheck($error->field === $field && $error->getMessage() === UpdateSettings::ERROR_CHANNEL, 'A channel outside the list is a field error.');
	}
}
$narrow = new UpdateChannelCatalog([UpdateChannel::Testing, UpdateChannel::Development], null);
try {
	UpdateSettings::replace($doc, UpdateSettings::draft($doc)['revision'], ['fwbranch' => 'stable', 'disablecheck' => false], $narrow);
	throw new RuntimeException('A channel the update system does not offer must be refused.');
} catch (InvalidField $error) {
	updCheck($error->field === 'fwbranch', 'A narrowed offer (downgrade guard) is enforced.');
}
try {
	UpdateSettings::replace($doc, str_repeat('0', 64), ['fwbranch' => 'stable', 'disablecheck' => false], $catalog);
	throw new RuntimeException('A stale revision must be refused.');
} catch (DomainException) {
}
$stored = $doc->saveXML();
updCheck(str_contains($stored, '<pkg_repo_conf_path>devel</pkg_repo_conf_path>'), 'A refused save writes nothing.');

// 5. Version file: plain line only.
$dir = sys_get_temp_dir() . '/fs20-update-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$file = $dir . '/version';
	file_put_contents($file, "2.0.0-DEVELOPMENT\n");
	updCheck((new UpdateChannelCatalog([], $file))->version() === '2.0.0-DEVELOPMENT', 'The installed version is read.');
	foreach (["a b\n", "x\ny\n", str_repeat('1', 65), '', "bad\0nul"] as $bad) {
		file_put_contents($file, $bad);
		updCheck((new UpdateChannelCatalog([], $file))->version() === null, 'A malformed version file reads as unknown.');
	}
	updCheck((new UpdateChannelCatalog([], $dir . '/missing'))->version() === null, 'A missing version file reads as unknown.');
	$model = (new UpdateChannelCatalog(UpdateChannel::cases(), $file))->model($read);
	updCheck(array_column($model['choices'], 'value') === ['stable', 'testing', 'devel'] && $model['channelLabel'] === 'Testing'
		&& $model['warning'] !== null, 'The model lists the channels.');

	// 6. Store, form and page.
	$config = new ConfigurationStore($dir);
	$config->initialize();
	$config->save($fixture);
	$form = UpdateSettingsForm::Save;
	updCheck($form->permission() === ApiPermission::EditUpdateSettings && $form->path() === '/api/v1/system/update/settings'
		&& $form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0], 'The command is registered under its page.');
	updCheck($form->schema()['fields']['fwbranch']['choices'] === ['stable', 'testing', 'devel'], 'The schema offers the channel names.');
	$page = new UpdateSettingsPage(new UpdateChannelCatalog(UpdateChannel::cases(), null));
	$packet = $page->read($config, $config->document(), UpdateSettingsForm::PATH)->packet();
	updCheck($packet['status'] === 200 && $packet['body']['data']['fwbranch'] === 'testing' && $packet['body']['data']['disablecheck'] === true
		&& isset($packet['body']['data']['revision'], $packet['body']['data']['choices']) && $packet['body']['data']['version'] === null, 'The reader serves the settings.');
	updCheck($page->read($config, $config->document(), UpdateSettingsForm::PATH . '/x')->packet()['status'] === 404, 'The reader serves the page path only.');
	$submit = static function (array $body, ?Closure $authorize = null) use ($config, $form, $catalog): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->run($config, $values, $authorize ?? static fn() => null, $catalog);
	};
	$revision = static fn(): string => UpdateSettings::draft($config->document())['revision'];
	$result = $submit(['revision' => $revision(), 'fwbranch' => 'stable', 'disablecheck' => false]);
	updCheck($result['fwbranch'] === 'stable' && UpdateSettings::read($config->document())->channel === UpdateChannel::Stable, 'The command saves through the store.');
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			updCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$reject(fn() => $submit(['revision' => $revision(), 'fwbranch' => 'nightly', 'disablecheck' => false]), 422, 'fwbranch');
	$reject(fn() => $submit(['revision' => str_repeat('0', 64), 'fwbranch' => 'stable', 'disablecheck' => false]), 409);
	$reject(fn() => $submit(['revision' => $revision(), 'fwbranch' => 'stable']), 422, 'disablecheck');
	$reject(fn() => $submit(['revision' => $revision(), 'fwbranch' => 'stable', 'disablecheck' => false], static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	$narrowForm = static fn(): array => $form->run($config, ['revision' => $revision(), 'fwbranch' => 'stable', 'disablecheck' => false], static fn() => null, $narrow);
	$reject($narrowForm, 422, 'fwbranch');

	// 7. Grants and routes.
	$grant = 'page-system-update-settings';
	updCheck(ApiPermission::UpdateSettings->permits([$grant], []) && ApiPermission::EditUpdateSettings->permits([$grant], [])
		&& !ApiPermission::EditUpdateSettings->permits([$grant], [], true) && !ApiPermission::EditUpdateSettings->permits([$grant, 'user-config-readonly'], [])
		&& !ApiPermission::UpdateSettings->permits(['page-system-advanced-network'], [])
		&& ApiPermission::UpdateSettings->permits([$grant], ['system.settings:read']) && !ApiPermission::EditUpdateSettings->permits([$grant], ['system.settings:read'])
		&& !ApiPermission::UpdateSettings->permits([$grant], ['interfaces:read']), 'The pinned grant, scope and read-only rules govern the page.');
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$secret = str_repeat('D', 43);
	$routeDir = sys_get_temp_dir() . '/fs20-update-routes-' . bin2hex(random_bytes(8));
	mkdir($routeDir, 0700);
	try {
		$users = ['reader' => [$grant], 'plain' => ['page-system-advanced-network']];
		$xml = '<freesense format="2.0"><system>';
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
		updCheck(ManagementRoute::resolve('/system/update/settings') === ManagementRoute::Shell
			&& ManagementRoute::resolve('/api/v1/system/update/settings') === ManagementRoute::CatalogData
			&& ManagementRoute::resolve('/assets/system/update-settings.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
		updCheck($call('GET', '/system/update/settings')['status'] === 200 && $call('GET', '/assets/system/update-settings.js')['status'] === 200,
			'The shell and the module need no credential.');
		updCheck($call('GET', '/api/v1/system/update/settings')['status'] === 401, 'An unauthenticated read answers 401.');
		$denied = $call('GET', '/api/v1/system/update/settings', 'plain');
		updCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
		$list = $call('GET', '/api/v1/system/update/settings', 'reader');
		updCheck($list['status'] === 200 && isset($list['body']['data']['fwbranch'], $list['body']['data']['choices']), 'The grant reads the settings.');
		updCheck($call('GET', '/api/v1/system/update/settings?x=1', 'reader')['status'] === 400, 'The read refuses a query.');
		$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		updCheck($put['status'] === 403 && !isset($put['body']['data']), 'The save answers 403 without the grant.');
		updCheck(isset(ManagementRouter::systemCommands()['saveUpdateSettings']), 'The command is registered with the router.');
	} finally {
		foreach (glob($routeDir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			is_file($file) && unlink($file);
		}
		rmdir($routeDir);
	}
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	rmdir($dir);
}
echo "Update settings checks passed.\n";
