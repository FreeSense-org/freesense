<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Interfaces\NicSettingsForm;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Nic\NicSettingsOperations;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkNic(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** A stand-in for NicSettingsService: canned reads, recorded writes, scripted failures. */
final class FakeNicSettings implements NicSettingsOperations {
	public array $calls = [];
	public ?Throwable $failure = null;
	public bool $reauthorize = true;
	public const string REVISION = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

	public function inventory(): array {
		$this->calls[] = ['inventory'];
		if ($this->failure instanceof RuntimeException) {
			throw $this->failure;
		}
		return ['revision' => self::REVISION, 'profile' => 'firewall', 'adapters' => [
			['id' => 'nic_52_54_00_aa_bb_01', 'device' => 'em0', 'driver' => 'em', 'assignment' => 'LAN', 'assigned' => true]]];
	}

	public function adapter(string $id): array {
		$this->calls[] = ['adapter', $id];
		if ($id === 'nic_000000000000') {
			throw new OutOfBoundsException('private: no such device em9');
		}
		return ['id' => $id, 'revision' => self::REVISION, 'settings' => ['checksum' => 'inherit']];
	}

	public function profile(): array {
		$this->calls[] = ['profile'];
		return ['revision' => self::REVISION, 'profile' => 'firewall', 'profiles' => [], 'checksumDefaultOff' => false,
			'checksumDefaultImported' => false, 'hnAltq' => false];
	}

	private function write(string $name, array $arguments, ?callable $authorize): array {
		$this->calls[] = [$name, ...$arguments];
		if ($authorize !== null && $this->reauthorize) {
			$authorize(new DOMDocument());
		}
		if ($this->failure !== null) {
			throw $this->failure;
		}
		return ['message' => 'Saved.', 'reboot' => true, 'revision' => str_repeat('b', 64), 'secret' => 'must not leak'];
	}

	public function saveAdapter(string $id, array $input, ?callable $authorize = null): array {
		return $this->write('saveAdapter', [$id, $input], $authorize);
	}

	public function applyRecommended(string $id, string $revision, ?callable $authorize = null): array {
		return $this->write('applyRecommended', [$id, $revision], $authorize);
	}

	public function saveProfile(array $input, ?callable $authorize = null): array {
		return $this->write('saveProfile', [$input], $authorize);
	}
}

$rev = FakeNicSettings::REVISION;
$page = 'page-interfaces-nicsettings';

// 1. One page grant covers reads and writes; the credential scope and read-only flag still apply.
checkNic(ApiPermission::NicSettings->permits([$page], ['interfaces.nicsettings:read'])
	&& !ApiPermission::EditNicSettings->permits([$page], ['interfaces.nicsettings:read'])
	&& ApiPermission::EditNicSettings->permits([$page], ['interfaces.nicsettings:write'])
	&& ApiPermission::NicSettings->permits([$page], []) && ApiPermission::EditNicSettings->permits([$page], []),
	'The page grant and scope must govern reads and writes.');
checkNic(!ApiPermission::NicSettings->permits(['page-interfaces'], []) && !ApiPermission::EditNicSettings->permits(['page-interfaces-groups'], [])
	&& !ApiPermission::NicSettings->permits([$page], ['interfaces.ipv6:write'])
	&& !ApiPermission::EditNicSettings->permits([$page], [], true) && !ApiPermission::EditNicSettings->permits([$page, 'user-config-readonly'], []),
	'Another grant, another scope or a read-only credential must not reach NIC Settings.');
checkNic(ApiPermission::EditNicSettings->value === 'interfaces.nicsettings:write'
	&& ApiPermission::EditNicSettings->scopeArea() === 'interfaces.nicsettings', 'The write scope names the NIC Settings area.');

// 2. Route table: clean pages, explicit reads and assets, strict adapter identifiers.
foreach ([NicSettingsForm::PAGE, NicSettingsForm::PAGE . '/profile'] as $path) {
	checkNic(ManagementRoute::resolve($path) === ManagementRoute::Shell, "Page $path must open the shell.");
}
$adapter = NicSettingsForm::PATH . '/adapter/nic_52_54_00_aa_bb_01';
checkNic(ManagementRoute::resolve(NicSettingsForm::PATH) === ManagementRoute::NicSettings
	&& ManagementRoute::resolve(NicSettingsForm::PATH . '/profile') === ManagementRoute::NicSettingsProfile
	&& ManagementRoute::resolve($adapter) === ManagementRoute::NicSettingsAdapter, 'NIC Settings reads are unregistered.');
foreach (['nic_52_54_00_AA_BB_01', 'em0', 'nic_52_54_00_aa_bb_01/x', '../nic_52_54_00_aa_bb_01', 'nic__52', 'nic_52-54', 'nic_' . str_repeat('a', 25)] as $bad) {
	checkNic(ManagementRoute::resolve(NicSettingsForm::PATH . '/adapter/' . $bad) === null, "Adapter id $bad was accepted.");
}
checkNic(ManagementRoute::resolve(NicSettingsForm::PATH . '/adapter') === null && ManagementRoute::resolve(NicSettingsForm::PAGE . '/adapter') === null
	&& ManagementRoute::resolve(NicSettingsForm::PAGE . '/other') === null, 'An unregistered NIC Settings path resolved.');
foreach ([ManagementRoute::NicSettings, ManagementRoute::NicSettingsAdapter, ManagementRoute::NicSettingsProfile] as $route) {
	checkNic($route->permission() === ApiPermission::NicSettings && $route->method() === 'GET' && $route->publicFile() === null
		&& $route->query('') === [], 'A NIC Settings read has the wrong grant or method.');
	try {
		$route->query('x=1');
		throw new RuntimeException('A NIC Settings read accepted a query field.');
	} catch (InvalidArgumentException) {
	}
}
checkNic(ManagementRoute::resolve('/assets/interfaces/nic-settings.js') === ManagementRoute::NicSettingsScript
	&& ManagementRoute::NicSettingsScript->publicFile() === ['www/assets/interfaces/nic-settings.js', 'text/javascript']
	&& ManagementRoute::resolve('/assets/interfaces/nic-settings.css') === ManagementRoute::NicSettingsStyles
	&& ManagementRoute::NicSettingsStyles->publicFile() === ['www/assets/interfaces/nic-settings.css', 'text/css']
	&& ManagementRoute::NicSettingsScript->permission() === null && ManagementRoute::NicSettingsStyles->permission() === null,
	'The page assets must be explicit public files.');
$prefix = dirname(__DIR__) . '/src/usr/local';
foreach (['www/assets/interfaces/nic-settings.js', 'www/assets/interfaces/nic-settings.css'] as $file) {
	checkNic(is_file("$prefix/$file"), "Missing shipped asset $file.");
}

// 3. Registered commands: three paths, one write grant, bounded requests, valid descriptors.
$commands = ManagementRouter::systemCommands();
$paths = [];
foreach (NicSettingsForm::cases() as $form) {
	checkNic(($commands[$form->value] ?? null) === $form, "{$form->value} is not a registered System command.");
	$schema = $form->schema();
	checkNic($form->permission() === ApiPermission::EditNicSettings && $schema['method'] === 'PUT' && $schema['encoding'] === 'json'
		&& $schema['path'] === $form->path() && str_starts_with($form->path(), NicSettingsForm::PATH . '/')
		&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0] && !isset($paths[$form->path()]), "Invalid registration for {$form->value}.");
	$paths[$form->path()] = true;
	foreach ($schema['fields'] as $name => $field) {
		checkNic(is_bool($field['required'] ?? null), "Declare whether {$form->value}.$name is required.");
		ScalarInput::validateDescriptor($field);
	}
	FormConditions::register($schema['checks'] ?? [], $schema['fields']);
}
checkNic(array_keys(NicSettingsForm::SaveAdapter->schema()['fields']) === ['revision', 'id', 'settings', 'mtu', 'tuning']
	&& array_keys(NicSettingsForm::ApplyRecommended->schema()['fields']) === ['revision', 'id']
	&& array_keys(NicSettingsForm::SaveProfile->schema()['fields']) === ['revision', 'profile', 'checksumDefaultOff', 'hnAltq'], 'The command fields differ from the contract.');
checkNic(array_keys(NicSettingsForm::SaveAdapter->schema()['fields']['settings']['fields']) === array_keys(NicSettingsForm::OFFLOADS)
	&& array_keys(NicSettingsForm::SaveAdapter->schema()['fields']['tuning']['fields']) === array_keys(NicSettingsForm::TUNING),
	'The offload or tuning members differ from the contract.');

// 4. Request validation straight from the descriptor, as the router applies it before the service runs.
$request = static function (NicSettingsForm $form, array|string $body, array $server = []) {
	$json = is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR);
	return FormInput::read($server + ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen($json)], $form->schema(), $json);
};
$refuse = static function (NicSettingsForm $form, array|string $body, int $status, string $field = '', array $server = []) use ($request): void {
	try {
		$request($form, $body, $server);
		throw new RuntimeException('An invalid request was accepted: ' . json_encode($body));
	} catch (FormError $error) {
		checkNic($error->status === $status && ($field === '' || isset($error->fields[$field])), "Expected $status/$field, got {$error->status}: " . json_encode($error->fields));
	}
};
$id = 'nic_52_54_00_aa_bb_01';
$adapterBody = ['revision' => $rev, 'id' => $id, 'settings' => ['checksum' => 'off', 'tso' => 'inherit', 'lro' => 'inherit', 'vlan' => 'on', 'wol' => 'inherit'],
	'mtu' => '9000', 'tuning' => ['fc' => '0', 'queues' => '4', 'rxds' => '']];
$ok = $request(NicSettingsForm::SaveAdapter, $adapterBody);
checkNic($ok['settings'] === $adapterBody['settings'] && $ok['mtu'] === '9000' && $ok['tuning']['queues'] === '4' && $ok['id'] === $id,
	'A valid adapter request was changed by validation.');
$request(NicSettingsForm::SaveAdapter, ['settings' => new stdClass(), 'tuning' => new stdClass()] + ['revision' => $rev, 'id' => $id, 'mtu' => '']);
foreach ([
	[['revision' => 'stale'] + $adapterBody, 'revision'],
	[array_diff_key($adapterBody, ['revision' => 1]), 'revision'],
	[array_diff_key($adapterBody, ['mtu' => 1]), 'mtu'],
	[['mtu' => 1500] + $adapterBody, 'mtu'],
	[['mtu' => '123456'] + $adapterBody, 'mtu'],
	[['id' => 'nic'] + $adapterBody, 'id'],
	[['id' => 'nic_' . str_repeat('a', 61)] + $adapterBody, 'id'],
	[['settings' => ['tso' => 'maybe']] + $adapterBody, 'settings'],
	[['settings' => ['jumbo' => 'on']] + $adapterBody, 'settings'],
	[['settings' => ['tso' => true]] + $adapterBody, 'settings'],
	[['tuning' => ['turbo' => '1']] + $adapterBody, 'tuning'],
	[['tuning' => ['queues' => '123456']] + $adapterBody, 'tuning'],
	[['tuning' => ['queues' => 4]] + $adapterBody, 'tuning'],
	[['settings' => 'inherit'] + $adapterBody, 'settings'],
] as [$body, $field]) {
	$refuse(NicSettingsForm::SaveAdapter, $body, 422, $field);
}
$refuse(NicSettingsForm::SaveAdapter, $adapterBody + ['extra' => 1], 422);
$refuse(NicSettingsForm::SaveAdapter, '[]', 400);
$refuse(NicSettingsForm::SaveAdapter, $adapterBody, 415, '', ['CONTENT_TYPE' => 'text/plain']);
$refuse(NicSettingsForm::SaveAdapter, $adapterBody, 413, '', ['CONTENT_LENGTH' => (string)(NicSettingsForm::SaveAdapter->schema()['maxRequestBytes'] + 1)]);
$refuse(NicSettingsForm::SaveAdapter, json_encode($adapterBody) . str_repeat(' ', NicSettingsForm::SaveAdapter->schema()['maxRequestBytes']), 413);
checkNic($request(NicSettingsForm::ApplyRecommended, ['revision' => $rev, 'id' => $id]) === ['revision' => $rev, 'id' => $id], 'Valid recommended request changed.');
$refuse(NicSettingsForm::ApplyRecommended, ['revision' => $rev], 422, 'id');
$profileBody = ['revision' => $rev, 'profile' => 'capture', 'checksumDefaultOff' => false, 'hnAltq' => true];
checkNic($request(NicSettingsForm::SaveProfile, $profileBody) === $profileBody, 'Valid profile request changed.');
foreach ([['profile' => 'turbo'], ['profile' => 1], ['checksumDefaultOff' => 'yes'], ['hnAltq' => 1]] as $change) {
	$refuse(NicSettingsForm::SaveProfile, $change + $profileBody, 422, array_key_first($change));
}
$refuse(NicSettingsForm::SaveProfile, array_diff_key($profileBody, ['hnAltq' => 1]), 422, 'hnAltq');

// 5. execute(): locked reauthorization first, projected receipt, public error mapping without native detail.
$directory = sys_get_temp_dir() . '/fs-nic-routes-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('N', 43);
	$configuration = static fn (string $grants, string $scope): string => '<freesense format="2.0"><system><user><name>tester</name>'
		. '<priv>page-system-restapi-keys</priv>' . implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", explode(' ', $grants)))
		. '</user></system><restapi><enable/><apitoken><username>tester</username><id>000000000001</id><scopes>' . $scope
		. '</scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken></restapi></freesense>';
	$store->save($configuration($page, 'interfaces.nicsettings:write'));
	$fake = new FakeNicSettings();
	$allow = static fn (DOMDocument $doc): bool => true;
	$receipt = NicSettingsForm::SaveAdapter->execute($store, $ok, $allow, $fake);
	checkNic($receipt === ['message' => 'Saved.', 'reboot' => true, 'revision' => str_repeat('b', 64)], 'The receipt must carry only message, reboot and revision.');
	checkNic($fake->calls === [['saveAdapter', $id, ['revision' => $rev, 'settings' => $ok['settings'], 'mtu' => '9000', 'tuning' => $ok['tuning']]]],
		'The adapter input differs from the service contract.');
	$fake->calls = [];
	NicSettingsForm::ApplyRecommended->execute($store, ['revision' => $rev, 'id' => $id], $allow, $fake);
	NicSettingsForm::SaveProfile->execute($store, $profileBody, $allow, $fake);
	checkNic($fake->calls === [['applyRecommended', $id, $rev], ['saveProfile', $profileBody]], 'Recommended and profile calls differ from the contract.');

	$denied = 0;
	$deny = static function (DOMDocument $doc) use (&$denied): void {
		$denied++;
		throw new FormError(403, 'forbidden', 'The grant was withdrawn.');
	};
	$fake->calls = [];
	foreach (NicSettingsForm::cases() as $form) {
		try {
			$form->execute($store, $form === NicSettingsForm::SaveAdapter ? $ok : ($form === NicSettingsForm::SaveProfile ? $profileBody : ['revision' => $rev, 'id' => $id]), $deny, $fake);
			throw new RuntimeException('A withdrawn grant still wrote.');
		} catch (FormError $error) {
			checkNic($error->status === 403, 'Revocation must answer 403.');
		}
	}
	checkNic($fake->calls === [] && $denied === 3, 'The service ran before the grant was rechecked.');
	// A revocation noticed under the service's own lock passes through unchanged.
	$fake->reauthorize = true;
	$passes = 0;
	$late = static function (DOMDocument $doc) use (&$passes): void {
		if (++$passes > 1) {
			throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		}
	};
	try {
		NicSettingsForm::SaveAdapter->execute($store, $ok, $late, $fake);
		throw new RuntimeException('A grant withdrawn under the lock still wrote.');
	} catch (FormError $error) {
		checkNic($error->status === 403 && $error->reason === 'forbidden', 'The locked revocation was rewritten.');
	}

	$fail = static function (Throwable $failure, callable $call) use ($fake): FormError {
		$fake->failure = $failure;
		try {
			$call();
		} catch (FormError $error) {
			return $error;
		} finally {
			$fake->failure = null;
		}
		throw new RuntimeException('The service failure was not reported.');
	};
	$save = static fn () => NicSettingsForm::SaveAdapter->execute($store, $ok, $allow, $fake);
	$error = $fail(new InvalidField('mtu', 'The MTU must be between 576 and 16384.'), $save);
	checkNic($error->status === 422 && $error->reason === 'invalid_fields' && $error->fields === ['mtu' => 'The MTU must be between 576 and 16384.'],
		'The MTU error must sit on the MTU field.');
	foreach (['settings.tso', 'tuning.queues', 'tuning.tx_abdicate', 'id'] as $field) {
		$error = $fail(new InvalidField($field, 'Not valid.'), $save);
		checkNic($error->fields === [$field => 'Not valid.'], "The $field error was not public.");
	}
	foreach (['internal.path', 'settings', 'tuning.', 'tuning.Q'] as $field) {
		$error = $fail(new InvalidField($field, 'private detail /dev/nic'), $save);
		checkNic($error->status === 422 && $error->fields === [] && !str_contains($error->getMessage(), 'private'), "Unregistered field $field leaked.");
	}
	$error = $fail(new DomainException('NIC settings changed. Reload before saving.'), $save);
	checkNic($error->status === 409 && $error->reason === 'revision_conflict'
		&& $error->getMessage() === 'NIC settings changed. Reload before saving.', 'A stale revision must answer 409.');
	$error = $fail(new RuntimeException('ifconfig em0: /dev/secret failed'), $save);
	checkNic($error->status === 503 && $error->reason === 'apply_failed' && !str_contains($error->getMessage(), 'ifconfig')
		&& str_contains($error->getMessage(), 'previous settings were restored'), 'A native failure must be reported without diagnostics.');
	$fake->calls = [];
	foreach (['nic_52_54_00_AA_BB_01', 'em0', '', 'nic_52_54_00_aa_bb_01 '] as $bad) {
		try {
			NicSettingsForm::SaveAdapter->execute($store, ['id' => $bad] + $ok, $allow, $fake);
			throw new RuntimeException('A bad adapter id reached the service.');
		} catch (FormError $error) {
			checkNic($error->status === 422 && isset($error->fields['id']), 'A bad adapter id must be a field error.');
		}
	}
	checkNic($fake->calls === [], 'The service saw an unchecked adapter id.');

	// 6. Router: authenticate and authorize before the service is built or the body parsed.
	$built = 0;
	$router = new ManagementRouter($prefix, $directory, '', '', 0, nicSettings: static function (ConfigurationStore $given) use (&$built, $fake) {
		$built++;
		return $fake;
	});
	$call = static function (string $method, string $uri, array $extra = []) use ($router, $secret): array {
		return $router->dispatch(array_merge(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
			'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret], $extra))->packet();
	};
	$store->save($configuration($page, 'interfaces.nicsettings:read'));
	$fake->calls = [];
	$list = $call('GET', NicSettingsForm::PATH);
	checkNic($list['status'] === 200 && $list['body']['data']['revision'] === $rev && $list['body']['data']['adapters'][0]['id'] === $id, 'The inventory read failed.');
	checkNic($call('GET', NicSettingsForm::PATH . '/profile')['body']['data']['hnAltq'] === false, 'The profile read failed.');
	$detail = $call('GET', $adapter);
	checkNic($detail['status'] === 200 && $detail['body']['data']['id'] === $id, 'The adapter read failed.');
	$missing = $call('GET', NicSettingsForm::PATH . '/adapter/nic_000000000000');
	checkNic($missing['status'] === 404 && !str_contains(json_encode($missing['body']), 'em9'), 'An unknown adapter must answer 404 without detail.');
	checkNic($call('GET', NicSettingsForm::PATH . '/adapter/em0')['status'] === 404, 'A malformed adapter id must answer 404.');
	checkNic($call('GET', NicSettingsForm::PATH . '?x=1')['status'] === 400
		&& $call('GET', NicSettingsForm::PATH, ['REQUEST_METHOD' => 'POST'])['status'] === 405, 'Reads must refuse queries and other methods.');
	$fake->failure = new RuntimeException('ifconfig crashed at /dev/secret');
	$down = $call('GET', NicSettingsForm::PATH);
	$fake->failure = null;
	checkNic($down['status'] === 503 && !str_contains(json_encode($down['body']), 'ifconfig'), 'An inspection failure leaked native detail.');
	$shell = $call('GET', NicSettingsForm::PAGE);
	checkNic($shell['status'] === 200 && $shell['type'] === 'text/html', 'The page URL must open the shell.');

	$built = 0;
	$fake->calls = [];
	foreach ([[$configuration('page-interfaces', 'interfaces.nicsettings:read'), 'another page grant'],
		[$configuration($page, 'interfaces.ipv6:read'), 'another scope'], [$configuration('page-status-services', ''), 'no grant']] as [$xml, $why]) {
		$store->save($xml);
		foreach ([NicSettingsForm::PATH, NicSettingsForm::PATH . '/profile', $adapter] as $uri) {
			checkNic($call('GET', $uri)['status'] === 403, "NIC Settings read admitted $why.");
		}
		checkNic($call('PUT', NicSettingsForm::SaveAdapter->path())['status'] === 403, "NIC Settings write admitted $why.");
	}
	$store->save($configuration($page, 'interfaces.nicsettings:read'));
	foreach (NicSettingsForm::cases() as $form) {
		checkNic($call('PUT', $form->path())['status'] === 403, 'A read-only scope reached a NIC Settings write.');
	}
	checkNic($built === 0 && $fake->calls === [], 'The service was built or called before authorization.');
	$unauthenticated = $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => NicSettingsForm::PATH])->packet();
	checkNic($unauthenticated['status'] === 401 && $built === 0, 'An anonymous NIC Settings read was served.');

	// 7. The forms registry lists the writes only to a key that may use them.
	$forms = static function (string $xml) use ($store, $router, $secret) {
		$store->save($xml);
		return $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => '/api/v1/forms', 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret])->packet()['body']['data']['operations'];
	};
	$operations = (array)$forms($configuration($page, 'interfaces.nicsettings:write'));
	checkNic(isset($operations['saveNicAdapter'], $operations['applyNicRecommended'], $operations['saveNicProfile'])
		&& $operations['saveNicAdapter']['path'] === NicSettingsForm::PATH . '/adapter', 'The registry did not offer the NIC Settings commands.');
	$operations = (array)$forms($configuration($page, 'interfaces.nicsettings:read'));
	checkNic(!isset($operations['saveNicAdapter']) && !isset($operations['saveNicProfile']) && !isset($operations['applyNicRecommended']),
		'The registry offered NIC Settings commands to a read-only key.');
	echo "NIC Settings grants, routes, registered commands, request limits, revision conflicts and error mapping passed.\n";
} finally {
	foreach (glob("$directory/*") as $file) {
		is_dir($file) ? array_map('unlink', glob("$file/*")) && rmdir($file) : unlink($file);
	}
	rmdir($directory);
}
