<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\System\CrashReporterForm;
use FreeSense\Http\System\CrashReporterPage;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\System\Crash\CrashReader;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function crashCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function crashTree(string $path): void {
	if (is_link($path) || is_file($path)) {
		@unlink($path);
		return;
	}
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (basename($entry) !== '.' && basename($entry) !== '..') {
			crashTree($entry);
		}
	}
	@rmdir($path);
}

$root = sys_get_temp_dir() . '/fs20-crash-' . bin2hex(random_bytes(8));
$crash = $root . '/crash';
$outside = $root . '/outside';
mkdir($crash, 0700, true);
mkdir($outside, 0700);
try {
	$phpLog = $root . '/PHP_errors.log';
	$reader = new CrashReader($crash, $phpLog);
	crashCheck($reader->files() === [], 'No data means an empty list.');

	// 1. Listing: PHP log, plain files, bookkeeping hidden, only regular files with plain names.
	file_put_contents($phpLog, "PHP Warning: synthetic\n");
	file_put_contents($crash . '/core.txt.0', "synthetic crash summary\n");
	file_put_contents($crash . '/info.0', "Dump header\n");
	file_put_contents($crash . '/minfree', "2048\n");
	file_put_contents($crash . '/bounds', "1\n");
	file_put_contents($crash . '/.hidden', 'x');
	file_put_contents($crash . '/bad name', 'x');
	file_put_contents($crash . '/' . str_repeat('a', 65), 'x');
	mkdir($crash . '/subdir');
	file_put_contents($crash . '/subdir/inner', 'x');
	$files = $reader->files();
	crashCheck(array_column($files, 'name') === ['PHP_errors.log', 'core.txt.0', 'info.0'],
		'Only the PHP log and plain crash files are listed: ' . json_encode(array_column($files, 'name')));
	crashCheck($files[0]['type'] === 'php' && $files[0]['id'] === CrashReader::PHP_ID && $files[1]['type'] === 'crash' && $files[1]['id'] === CrashReader::idOf('core.txt.0')
		&& strlen($files[1]['id']) === 32 && $files[1]['readable'] === true && $files[1]['size'] === 24, 'Rows carry type, id, size and readability.');
	file_put_contents($phpLog, '');
	crashCheck(array_column($reader->files(), 'name') === ['core.txt.0', 'info.0'], 'An empty PHP log is no crash data.');
	file_put_contents($phpLog, "PHP Warning: synthetic\n");

	// 2. Reading: text, binary, traversal, unknown ids.
	$text = $reader->read(CrashReader::idOf('core.txt.0'));
	crashCheck($text !== null && $text['name'] === 'core.txt.0' && $text['content'] === "synthetic crash summary\n", 'A crash file reads back.');
	$binary = "\x00\x01\xff\xfe" . random_bytes(64);
	file_put_contents($crash . '/vmcore.0', $binary);
	$read = $reader->read(CrashReader::idOf('vmcore.0'));
	crashCheck($read !== null && $read['content'] === $binary, 'Binary content comes back exactly.');
	$page = new CrashReporterPage($reader);
	mkdir($root . '/cfg', 0700);
	$store = new ConfigurationStore($root . '/cfg');
	$store->initialize();
	$packet = $page->read($store, $store->document(), CrashReporterForm::PATH . '/file/' . CrashReader::idOf('vmcore.0'))->packet();
	crashCheck($packet['status'] === 200 && base64_decode($packet['body']['data']['contentBase64'], true) === $binary && $packet['body']['data']['name'] === 'vmcore.0',
		'The download wraps the bytes in base64.');
	foreach (['../outside', '..', '/etc/passwd', 'core.txt.0', '', str_repeat('f', 31), str_repeat('G', 32), str_repeat('f', 33), 'PHP',
		"00000000000000000000000000000001\n"] as $id) {
		crashCheck($reader->read($id) === null, 'The id ' . json_encode($id) . ' names nothing.');
	}
	foreach (['/file/..%2Foutside', '/file/' . str_repeat('0', 32), '/delete', '/file/'] as $suffix) {
		crashCheck($page->read($store, $store->document(), CrashReporterForm::PATH . $suffix)->packet()['status'] === 404, "The page answers 404 for $suffix.");
	}
	file_put_contents($outside . '/secret.txt', 'outside secret');

	// 3. Symlinks are never followed: a link in the crash directory, a linked PHP log, a linked directory.
	$linkable = true;
	if (!@symlink($outside . '/secret.txt', $crash . '/evil.0')) {
		$linkable = false;
	}
	if ($linkable) {
		crashCheck(!in_array('evil.0', array_column($reader->files(), 'name'), true), 'A link in the crash directory is not listed.');
		crashCheck($reader->read(CrashReader::idOf('evil.0')) === null, 'A link in the crash directory cannot be read.');
		try {
			$reader->deleteOne(CrashReader::idOf('evil.0'));
			throw new RuntimeException('A link cannot be deleted through the page.');
		} catch (InvalidField) {
		}
		crashCheck(is_link($crash . '/evil.0') && is_file($outside . '/secret.txt'), 'The link and its target are untouched.');
		$linkedLog = $root . '/linked.log';
		symlink($outside . '/secret.txt', $linkedLog);
		mkdir($root . '/empty');
		$linkedReader = new CrashReader($root . '/empty', $linkedLog);
		crashCheck(!in_array('linked.log', array_column($linkedReader->files(), 'name'), true) && $linkedReader->read(CrashReader::PHP_ID) === null, 'A linked PHP log is ignored.');
		$linkedReader->deleteAll($linkedReader->revision());
		crashCheck(file_get_contents($outside . '/secret.txt') === 'outside secret', 'Delete-all never writes through a link.');
		$linkedDir = $root . '/linked-crash';
		symlink($outside, $linkedDir);
		file_put_contents($outside . '/core.txt.9', 'x');
		crashCheck((new CrashReader($linkedDir, $root . '/none.log'))->files() === [], 'A linked crash directory is not listed.');
		unlink($crash . '/evil.0');
		unlink($linkedLog);
		unlink($linkedDir);
	}

	// 4. Size limits: exactly at the limit reads, one over is refused, the list flags it.
	file_put_contents($crash . '/edge.0', str_repeat('a', CrashReader::MAX_READ_BYTES));
	file_put_contents($crash . '/huge.0', str_repeat('b', CrashReader::MAX_READ_BYTES + 1));
	$rows = array_column($reader->files(), null, 'name');
	crashCheck($rows['edge.0']['readable'] === true && $rows['huge.0']['readable'] === false, 'The list flags a file over the limit.');
	crashCheck(strlen($reader->read(CrashReader::idOf('edge.0'))['content']) === CrashReader::MAX_READ_BYTES, 'A file at the limit reads.');
	try {
		$reader->read(CrashReader::idOf('huge.0'));
		throw new RuntimeException('A file over the limit must be refused.');
	} catch (DomainException) {
	}
	$packet = $page->read($store, $store->document(), CrashReporterForm::PATH . '/file/' . CrashReader::idOf('huge.0'))->packet();
	crashCheck($packet['status'] === 422 && !isset($packet['body']['data']), 'The page refuses a huge file without content.');
	$many = $root . '/many';
	mkdir($many);
	for ($i = 0; $i < CrashReader::MAX_FILES + 20; $i++) {
		file_put_contents($many . '/f' . $i, 'x');
	}
	crashCheck(count((new CrashReader($many, $root . '/none.log'))->files()) === CrashReader::MAX_FILES, 'The list is bounded.');

	// 5. Delete one: a crash file goes, the PHP log is emptied (not removed), unknown ids fail on the field.
	$reader->deleteOne(CrashReader::idOf('info.0'));
	crashCheck(!is_file($crash . '/info.0') && is_file($outside . '/secret.txt'), 'Delete removes the file only.');
	$reader->deleteOne(CrashReader::PHP_ID);
	crashCheck(is_file($phpLog) && filesize($phpLog) === 0, 'Deleting the PHP log empties it in place.');
	foreach ([CrashReader::idOf('info.0'), str_repeat('a', 32), '../x', ''] as $id) {
		try {
			$reader->deleteOne($id);
			throw new RuntimeException('Deleting an unknown id must fail.');
		} catch (InvalidField $error) {
			crashCheck($error->field === 'id', 'The failure names the id field.');
		}
	}

	// 6. Delete all: needs the revision of the listing seen, keeps savecore bookkeeping and everything else.
	file_put_contents($phpLog, "PHP Warning: again\n");
	$revision = $reader->revision();
	file_put_contents($crash . '/core.txt.7', 'new');
	try {
		$reader->deleteAll($revision);
		throw new RuntimeException('A stale revision must be refused.');
	} catch (DomainException) {
	}
	crashCheck(is_file($crash . '/core.txt.7') && is_file($crash . '/core.txt.0'), 'A refused delete removes nothing.');
	$count = $reader->deleteAll($reader->revision());
	crashCheck($count >= 4 && $reader->files() === [], 'Delete-all clears the list.');
	crashCheck(is_file($crash . '/minfree') && is_file($crash . '/bounds') && is_file($crash . '/subdir/inner') && is_file($crash . '/.hidden')
		&& is_file($crash . '/bad name') && is_file($outside . '/secret.txt') && filesize($phpLog) === 0, 'Bookkeeping, other entries and outside files stay.');
	crashCheck($reader->revision() !== $revision, 'The revision follows the content.');

	// 7. Missing locations read as no data and never fail.
	$absent = new CrashReader($root . '/nowhere', $root . '/none.log');
	crashCheck($absent->files() === [] && $absent->read(CrashReader::PHP_ID) === null && $absent->deleteAll($absent->revision()) === 0, 'Missing locations are empty.');

	// 8. Forms: schemas, execution, error mapping.
	foreach (CrashReporterForm::cases() as $form) {
		crashCheck($form->permission() === ApiPermission::EditCrashReporter && str_starts_with($form->path(), CrashReporterForm::PATH)
			&& isset($form->schema()['confirmation']) && $form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0], $form->value . ' is registered with a confirmation.');
	}
	file_put_contents($crash . '/core.txt.1', 'one');
	file_put_contents($crash . '/core.txt.2', 'two');
	$submit = static function (CrashReporterForm $form, array $body, ?Closure $authorize = null) use ($store, $reader): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, $authorize ?? static fn() => null, $reader);
	};
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			crashCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	crashCheck($submit(CrashReporterForm::DeleteOne, ['id' => CrashReader::idOf('core.txt.1')])['deleted'] === 1 && !is_file($crash . '/core.txt.1'),
		'The single delete command removes one file.');
	$reject(fn() => $submit(CrashReporterForm::DeleteOne, ['id' => CrashReader::idOf('core.txt.1')]), 422, 'id');
	$reject(fn() => $submit(CrashReporterForm::DeleteOne, ['id' => '../etc/passwd']), 422, 'id');
	$reject(fn() => $submit(CrashReporterForm::DeleteAll, ['revision' => str_repeat('0', 64)]), 409);
	$reject(fn() => $submit(CrashReporterForm::DeleteAll, ['revision' => 'nope']), 422, 'revision');
	$reject(fn() => $submit(CrashReporterForm::DeleteOne, ['id' => CrashReader::idOf('core.txt.2')], static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	crashCheck(is_file($crash . '/core.txt.2'), 'A refused authorization deletes nothing.');
	crashCheck($submit(CrashReporterForm::DeleteAll, ['revision' => $reader->revision()])['deleted'] === 1 && !is_file($crash . '/core.txt.2'),
		'The delete-all command clears the data.');
	$list = $page->read($store, $store->document(), CrashReporterForm::PATH)->packet()['body']['data'];
	crashCheck($list['files'] === [] && $list['maxDownloadBytes'] === CrashReader::MAX_READ_BYTES && strlen($list['revision']) === 64, 'The list read model is complete.');

	// 9. Grants and routes.
	$grant = 'page-diagnostics-crash-reporter';
	crashCheck(ApiPermission::CrashReporter->permits([$grant], []) && ApiPermission::EditCrashReporter->permits([$grant], [])
		&& !ApiPermission::EditCrashReporter->permits([$grant], [], true) && !ApiPermission::EditCrashReporter->permits([$grant, 'user-config-readonly'], [])
		&& !ApiPermission::CrashReporter->permits(['page-diagnostics-showstates'], [])
		&& ApiPermission::CrashReporter->permits([$grant], ['diagnostics:read']) && !ApiPermission::EditCrashReporter->permits([$grant], ['diagnostics:read'])
		&& !ApiPermission::CrashReporter->permits([$grant], ['system.settings:read']), 'The pinned grant, scope and read-only rules govern the page.');
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$secret = str_repeat('E', 43);
	$routeDir = $root . '/routes';
	mkdir($routeDir, 0700);
	$users = ['reader' => [$grant], 'plain' => ['page-diagnostics-showstates']];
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
	crashCheck(ManagementRoute::resolve('/diagnostics/crash-reporter') === ManagementRoute::Shell
		&& ManagementRoute::resolve('/api/v1/diagnostics/crash-reporter') === ManagementRoute::CatalogData
		&& ManagementRoute::resolve('/assets/diagnostics/crash-reporter.js') === ManagementRoute::CatalogAsset
		&& ManagementRoute::resolve('/api/v1/diagnostics/crash-reporter/file/' . str_repeat('a', 32)) === ManagementRoute::CatalogData
		&& ManagementRoute::resolve('/api/v1/diagnostics/crash-reporter/file/../../etc') === null
		&& ManagementRoute::resolve('/api/v1/diagnostics/crash-reporter/file/' . str_repeat('a', 31)) === null,
			'The page and its download resolve through the catalogue only for a well-formed id.');
	crashCheck($call('GET', '/diagnostics/crash-reporter')['status'] === 200
		&& $call('GET', '/assets/diagnostics/crash-reporter.js')['status'] === 200, 'The shell and the module need no credential.');
	crashCheck($call('GET', '/api/v1/diagnostics/crash-reporter')['status'] === 401, 'An unauthenticated read answers 401.');
	$denied = $call('GET', '/api/v1/diagnostics/crash-reporter', 'plain');
	crashCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
	$deniedFile = $call('GET', '/api/v1/diagnostics/crash-reporter/file/' . str_repeat('a', 32), 'plain');
	crashCheck($deniedFile['status'] === 403 && !isset($deniedFile['body']['data']), 'A download without the grant answers 403.');
	crashCheck($call('GET', '/api/v1/diagnostics/crash-reporter?x=1', 'reader')['status'] === 400, 'The list refuses a query.');
	foreach (CrashReporterForm::cases() as $form) {
		$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		crashCheck($put['status'] === 403 && !isset($put['body']['data']), $form->value . ' answers 403 without the grant.');
	}
	crashCheck(isset(ManagementRouter::systemCommands()['deleteCrashData'], ManagementRouter::systemCommands()['deleteCrashFile']), 'The commands are registered with the router.');
} finally {
	crashTree($root);
}
echo "Crash report checks passed.\n";
