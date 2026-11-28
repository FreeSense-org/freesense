<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\System\NoticeForm;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkApi(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

// The permission mapping: the pinned privileges, the administrator marker, scopes and the read-only restriction.
$read = ApiPermission::Notices;
$write = ApiPermission::EditNotices;
checkApi($read->value === 'system.notices' && $write->value === 'system.notices:write', 'Permission names');
checkApi($read->permits(['user-view-notices'], []) && $read->permits(['user-view-clear-notices'], []) && $read->permits(['fs-administrator'], []),
	'Viewing is granted by either privilege and the administrator marker');
checkApi(!$read->permits([], []) && !$read->permits(['page-system-advanced-notifications'], []) && !$read->permits(['user-copy-files'], []), 'No other privilege views notices');
checkApi($write->permits(['user-view-clear-notices'], []) && $write->permits(['fs-administrator'], []) && !$write->permits(['user-view-notices'], [])
	&& !$write->permits([], []), 'Only the clear privilege writes');
checkApi(!$write->permits(['user-view-clear-notices', 'user-config-readonly'], []) && !$write->permits(['user-view-clear-notices'], [], true), 'A read-only owner cannot write');
checkApi($read->permits(['user-view-notices'], ['system:read']) && !$read->permits(['user-view-notices'], ['firewall:read'])
	&& !$write->permits(['user-view-clear-notices'], ['system:read'])
	&& $write->permits(['user-view-clear-notices'], ['system:write']), 'Credential scopes');

// Descriptors.
foreach (NoticeForm::cases() as $form) {
	$schema = $form->schema();
	checkApi($schema['method'] === 'PUT' && $schema['encoding'] === 'json' && str_starts_with($schema['path'], '/api/v1/notices/')
		&& $form->permission() === ApiPermission::EditNotices
		&& is_int($schema['maxRequestBytes']), 'Descriptor ' . $form->value);
}
checkApi(array_keys(NoticeForm::Clear->schema()['fields']) === [] && NoticeForm::Dismiss->schema()['fields']['id']['required'] === true
	&& NoticeForm::MarkRead->schema()['fields']['id']['required'] === false, 'Descriptor fields');

$directory = sys_get_temp_dir() . '/fs-notice-api-' . bin2hex(random_bytes(6));
$now = 1700000000;
mkdir($directory, 0700);
try {
	$clock = static function () use (&$now): int { return $now; };
	$inbox = new NoticeInbox("$directory/inbox", $clock);
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('C', 43);
	$users = ['none' => ['page-system-advanced-admin'], 'viewer' => ['user-view-notices'], 'cleaner' => ['user-view-clear-notices'],
		'readonly' => ['user-view-clear-notices', 'user-config-readonly'], 'viewcfg' => ['user-view-notices', 'page-system-advanced-notifications']];
	$config = '<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$config .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$store->save($config . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $directory, '', '', 0, notices: $inbox);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = [], ?string $body = null) use ($router, $secret, $users): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) $server['HTTP_AUTHORIZATION'] = 'Bearer fsk_' . sprintf('%012x', array_search($user, array_keys($users), true) + 1) . '_' . $secret;
		if ($body !== null) {
			$server['CONTENT_LENGTH'] = strlen($body);
			$GLOBALS['fsRequestBody'] = $body;
		}
		try {
			return $router->dispatch($server)->packet();
		} catch (FormError $error) {
			// The front controller turns a refused form into its status; the router raises it.
			return ['status' => $error->status];
		}
	};
	$one = $inbox->add(Notice::create(Severity::Warning, 'Gateway WAN is down', "Packet loss\n100%", $now, 'gateway', '/status/gateways'));
	$now += 10;
	$two = $inbox->add(Notice::create(Severity::Info, '<img src=x onerror=alert(1)>', '', $now));

	// Reads: unauthenticated 401, no privilege 403, then the shape, newest first, and no query or method change.
	checkApi($call('GET', '/api/v1/notices')['status'] === 401 && $call('GET', '/api/v1/notices/count')['status'] === 401, 'Reads need a key');
	foreach (['none', 'readonly-less'] as $user) {
		if ($user === 'readonly-less') continue;
		checkApi($call('GET', '/api/v1/notices', $user)['status'] === 403 && $call('GET', '/api/v1/notices/count', $user)['status'] === 403,
			'A key without a notice privilege cannot read');
	}
	foreach (['viewer', 'cleaner', 'readonly', 'viewcfg'] as $user) {
		$list = $call('GET', '/api/v1/notices', $user);
		$data = $list['body']['data'] ?? [];
		checkApi($list['status'] === 200 && array_keys($data) === ['items', 'unread', 'total'] && $data['unread'] === 2 && $data['total'] === 2
			&& array_column($data['items'], 'id') === [$two['id'], $one['id']], "$user reads the list: " . json_encode($list));
		checkApi(array_keys($data['items'][1]) === ['id', 'severity', 'source', 'subject', 'body', 'url', 'created', 'count', 'read', 'updated']
			&& $data['items'][0]['subject'] === '<img src=x onerror=alert(1)>', 'Item fields; markup stays text');
		$count = $call('GET', '/api/v1/notices/count', $user);
		checkApi($count['status'] === 200 && $count['body']['data'] === ['unread' => 2, 'total' => 2, 'highest' => 'warning'], "$user reads the count");
	}
	checkApi($call('GET', '/api/v1/notices?x=1', 'viewer')['status'] === 400 && $call('POST', '/api/v1/notices', 'viewer')['status'] === 405
		&& $call('GET', '/api/v1/notices/count', 'viewer', [], null)['status'] === 200, 'Query and method limits');

	// The session reports what the bell may do.
	$permissions = static fn(string $user): array => $call('GET', '/api/v1/session', $user)['body']['data']['permissions'];
	checkApi(($permissions('viewer')['notices'] ?? false) === true && !isset($permissions('viewer')['noticesEditor'])
		&& ($permissions('cleaner')['noticesEditor'] ?? false) === true && !isset($permissions('none')['notices'])
		&& !isset($permissions('readonly')['noticesEditor']) && ($permissions('readonly')['notices'] ?? false) === true, 'Session permissions');
	checkApi(($permissions('viewcfg')['advancedNotifications'] ?? false) === true && !isset($permissions('cleaner')['advancedNotifications']),
		'The settings link follows its own grant');

	// Refused writes over the router: no key, no privilege, no command header, wrong command, no page origin. Nothing changes.
	$put = static function (string $uri, string $command, string $user, array $extra = []) use ($call): array {
		return $call('PUT', $uri, $user, $extra + ['HTTP_X_FREESENSE_COMMAND' => $command, 'HTTP_ORIGIN' => 'http://127.0.0.1:80', 'CONTENT_TYPE' => 'application/json']);
	};
	foreach ([['/api/v1/notices/read', 'markNoticesRead'], ['/api/v1/notices/dismiss', 'dismissNotice'], ['/api/v1/notices/clear', 'clearNotices']] as [$uri, $command]) {
		foreach (['none', 'viewer', 'readonly'] as $user) {
			checkApi($put($uri, $command, $user)['status'] === 403, "$user must not run $command");
		}
		checkApi($call('PUT', $uri, null, ['HTTP_X_FREESENSE_COMMAND' => $command])['status'] === 401, "$command needs a key");
		checkApi($call('PUT', $uri, 'cleaner', ['HTTP_ORIGIN' => 'http://127.0.0.1:80', 'CONTENT_TYPE' => 'application/json'])['status'] === 400, "$command needs the command header");
		checkApi($put($uri, 'other', 'cleaner')['status'] === 400, "$command rejects another command name");
		checkApi($call('PUT', $uri, 'cleaner', ['HTTP_X_FREESENSE_COMMAND' => $command, 'CONTENT_TYPE' => 'application/json'])['status'] === 403, "$command needs the page origin");
		checkApi($call('GET', $uri, 'cleaner')['status'] === 405, "$command is not a read");
	}
	checkApi($inbox->counts()['total'] === 2, 'Refused writes changed nothing');

	// Granted writes run the command class on a parsed body, re-checking the owner's grant like the router does.
	$run = static function (NoticeForm $form, string $user, array $body) use ($store, $inbox, $secret, $users): array {
		$authorize = static function (DOMDocument $doc) use ($user, $secret, $users): void {
			$identity = FreeSense\Auth\ApiIdentity::authenticate($doc, 'Bearer fsk_' . sprintf('%012x', array_search($user, array_keys($users), true) + 1) . '_' . $secret, time());
			if ($identity === null || !$identity->allows(ApiPermission::EditNotices)) throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		};
		try {
			$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode((object)$body, JSON_THROW_ON_ERROR));
			return ['status' => 200, 'data' => $form->execute($store, $values, $authorize, $inbox)];
		} catch (FormError $error) {
			return ['status' => $error->status];
		}
	};
	foreach (['none', 'viewer', 'readonly'] as $user) {
		checkApi($run(NoticeForm::Clear, $user, [])['status'] === 403, "$user cannot clear even when the route is bypassed");
	}
	checkApi($inbox->counts()['total'] === 2, 'The re-check changed nothing');
	$result = $run(NoticeForm::MarkRead, 'cleaner', ['id' => $one['id']]);
	checkApi($result['status'] === 200 && $result['data'] === ['changed' => 1, 'unread' => 1, 'total' => 2, 'highest' => 'info'], 'Mark one read: ' . json_encode($result));
	checkApi($run(NoticeForm::MarkRead, 'cleaner', ['id' => $one['id']])['data']['changed'] === 0, 'Mark read twice');
	$result = $run(NoticeForm::MarkRead, 'cleaner', []);
	checkApi($result['data'] === ['changed' => 1, 'unread' => 0, 'total' => 2, 'highest' => null], 'Mark all read');
	checkApi($run(NoticeForm::MarkRead, 'cleaner', ['id' => '1700000000ffffffffffff'])['status'] === 404
		&& $run(NoticeForm::Dismiss, 'cleaner', ['id' => '1700000000ffffffffffff'])['status'] === 404, 'Unknown id is a 404');
	foreach (['../../etc/passwd', 'x', '1700000000FFFFFFFFFFFF', str_repeat('a', 40)] as $bad) {
		$answer = $run(NoticeForm::Dismiss, 'cleaner', ['id' => $bad]);
		checkApi(in_array($answer['status'], [404, 422], true) && $inbox->counts()['total'] === 2, 'A malformed id is refused: ' . $bad);
	}
	checkApi($run(NoticeForm::Dismiss, 'cleaner', [])['status'] === 422
		&& $run(NoticeForm::Dismiss, 'cleaner', ['id' => $one['id'], 'x' => 1])['status'] === 422, 'The id is required and nothing else is accepted');
	$result = $run(NoticeForm::Dismiss, 'cleaner', ['id' => $one['id']]);
	checkApi($result['status'] === 200 && $result['data']['changed'] === 1 && $result['data']['total'] === 1 && $inbox->has($two['id']) && !$inbox->has($one['id']), 'Dismiss one');
	checkApi($run(NoticeForm::Dismiss, 'cleaner', ['id' => $one['id']])['status'] === 404, 'A second dismiss is a 404');
	checkApi($run(NoticeForm::Clear, 'cleaner', []) === ['status' => 200, 'data' => ['changed' => 1, 'unread' => 0, 'total' => 0, 'highest' => null]], 'Clear');
	checkApi($run(NoticeForm::Clear, 'cleaner', [])['data']['changed'] === 0, 'Clear twice');
	checkApi($call('GET', '/api/v1/notices/count', 'viewer')['body']['data'] === ['unread' => 0, 'total' => 0, 'highest' => null], 'The empty count');

	// The scripts the bell loads are public assets of the shell.
	foreach (['/assets/shell/notices.js', '/assets/shell/notices.css'] as $asset) {
		checkApi($call('GET', $asset)['status'] === 200, "$asset is served");
	}
	// The command class works on its own with an injected inbox as well.
	$inbox->add(Notice::create(Severity::Error, 'Direct', '', $now));
	try {
		NoticeForm::Dismiss->run(['id' => '1700000000aaaaaaaaaaaa'], $inbox);
		throw new RuntimeException('An unknown id was accepted.');
	} catch (FormError $error) {
		checkApi($error->status === 404, 'run() reports 404');
	}
} finally {
	$remove = static function (string $path) use (&$remove): void {
		foreach (scandir($path) ?: [] as $entry) {
			if ($entry !== '.' && $entry !== '..') is_dir("$path/$entry") ? $remove("$path/$entry") : unlink("$path/$entry");
		}
		rmdir($path);
	};
	if (is_dir($directory)) $remove($directory);
}

echo "Notice API: permission matrix, session flags, reads, commands, ids, 404, idempotence and assets passed.\n";
