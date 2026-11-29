<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * Browser-test harness: runs the real ManagementRouter on a synthetic pinned-format configuration, one JSON request
 * per input line. Used by tests/web/test_sign_in.py inside the PHP 8.6 container. All accounts are synthetic.
 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{FormError,ManagementRouter};
use FreeSense\System\Admin\{AdminAccessConfig,AntiLockoutGuard};

require dirname(__DIR__, 3) . '/src/usr/local/FreeSense/autoload.php';

final class InputWrapper {
	public static string $body = '';
	private int $position = 0;
	public $context;
	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool { return $path === 'php://input'; }
	public function stream_read(int $count): string { $chunk = substr(self::$body, $this->position, $count); $this->position += strlen($chunk); return $chunk; }
	public function stream_eof(): bool { return $this->position >= strlen(self::$body); }
	public function stream_stat(): array { return []; }
}
ini_set('display_errors', '0');
set_error_handler(static function (int $level, string $message): bool {
	if (!(error_reporting() & $level)) return false;
	throw new RuntimeException('Management I/O failed.');
}, E_WARNING | E_NOTICE);
$in = STDIN;
$out = STDOUT;
stream_wrapper_unregister('php');
stream_wrapper_register('php', InputWrapper::class);

$directory = '/tmp/fs-signin-browser';
@mkdir($directory, 0700);
$xml = file_get_contents(dirname(__DIR__) . '/accounts/pinned-config.xml');
foreach ([["<restapi>\n\t\t<apitoken>", "<restapi>\n\t\t<enable></enable>\n\t\t<apitoken>"],
	["<uid>0</uid>\n\t\t\t<priv>user-shell-access</priv>", "<uid>0</uid>\n\t\t\t<priv>user-shell-access</priv>\n\t\t\t<priv>page-system-restapi-keys</priv>"]] as [$old, $new]) {
	$xml = str_replace($old, $new, $xml);
}
file_put_contents($directory . '/config.xml', $xml);
chmod($directory . '/config.xml', 0600);
$store = new ConfigurationStore($directory);
$router = new ManagementRouter('/check/freesense/src/usr/local', $directory, '', '', 0);

$control = static function (array $request) use ($store, $directory, $xml): array {
	switch ($request['control']) {
		case 'reset':
			foreach (glob($directory . '/*.json') as $file) unlink($file);
			file_put_contents($directory . '/config.xml', $xml);
			return ['ok' => true];
		case 'settings':
			file_put_contents($directory . '/login-protection.json', json_encode($request['values']));
			chmod($directory . '/login-protection.json', 0600);
			@unlink($directory . '/login-attempts.json');
			return ['ok' => true];
		case 'sessions':
			return ['count' => (int)(new DOMXPath($store->document()))->evaluate('count(/freesense/restapi/apitoken[session])')];
		case 'expire-idle':
			$ids = [];
			foreach ((new DOMXPath($store->document()))->query('/freesense/restapi/apitoken[session]/id') as $id) $ids[$id->textContent] = time() - 99999;
			file_put_contents($directory . '/session-activity.json', json_encode($ids));
			chmod($directory . '/session-activity.json', 0600);
			return ['ok' => true];
		case 'expire-lifetime':
			$store->editDocument(function (DOMDocument $doc): void {
				foreach ((new DOMXPath($doc))->query('/freesense/restapi/apitoken[session]/expires') as $expires) $expires->textContent = (string)(time() - 5);
			});
			return ['ok' => true];
		case 'disable-admin':
			$store->editDocument(function (DOMDocument $doc): void {
				$user = (new DOMXPath($doc))->query('/freesense/system/user[name="admin"]')->item(0);
				$user->appendChild($doc->createElement('disabled'));
			});
			return ['ok' => true];
		case 'key-sign-in':
			$store->editDocument(function (DOMDocument $doc) use ($request): void {
				AdminAccessConfig::replace($doc, AdminAccessConfig::view($doc, 'video')['revision'], ['webgui-api-key-sign-in' => (bool)$request['on']], 'video', new AntiLockoutGuard());
			});
			return ['ok' => true];
		case 'second-user':
			// A second local account with every page grant, for the per-user profile tests.
			$store->editDocument(function (DOMDocument $doc) use ($request): void {
				$user = $doc->createElement('user');
				foreach (['name' => $request['name'], 'descr' => $request['descr'] ?? '', 'scope' => 'user',
					'bcrypt-hash' => password_hash($request['password'], PASSWORD_BCRYPT, ['cost' => 4]),
					'uid' => '2100'] as $tag => $text) {
					$user->appendChild($doc->createElement($tag))->textContent = $text;
				}
				foreach (['page-all', 'page-system-restapi-keys'] as $grant) $user->appendChild($doc->createElement('priv'))->textContent = $grant;
				(new DOMXPath($doc))->query('/freesense/system')->item(0)->appendChild($user);
			});
			return ['ok' => true];
		case 'two-factor':
			$store->editDocument(function (DOMDocument $doc) use ($request): void {
				(new FreeSense\Auth\TwoFactor\TwoFactorAccounts($doc))->enable($request['user'], $request['secret'],
					[hash('sha256', 'one'), hash('sha256', 'two')]);
			});
			return ['ok' => true];
		case 'two-factor-require':
			$store->editDocument(function (DOMDocument $doc) use ($request): void {
				(new FreeSense\Auth\TwoFactor\TwoFactorAccounts($doc))->mark('user', $request['user'], true);
			});
			return ['ok' => true];
		case 'profile-files':
			return ['files' => array_map('basename', glob($directory . '/profile-*.json'))];
		case 'api-key':
			$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
			$id = bin2hex(random_bytes(6));
			$store->editDocument(function (DOMDocument $doc) use ($id, $secret): void {
				$key = $doc->createElement('apitoken');
				foreach (['username' => 'admin', 'id' => $id, 'hash' => hash('sha256', $secret), 'descr' => 'Browser test', 'created' => (string)time()] as $name => $text) {
					$key->appendChild($doc->createElement($name))->textContent = $text;
				}
				(new DOMXPath($doc))->query('/freesense/restapi')->item(0)->appendChild($key);
			});
			return ['token' => 'fsk_' . $id . '_' . $secret];
	}
	return ['error' => 'unknown control'];
};

while (($line = fgets($in)) !== false) {
	$request = json_decode($line, true, flags: JSON_THROW_ON_ERROR);
	if (isset($request['control'])) {
		fwrite($out, json_encode($control($request)) . "\n");
		continue;
	}
	InputWrapper::$body = (string)($request['body'] ?? '');
	$server = ['HTTP_HOST' => '127.0.0.1:' . $request['port'], 'SERVER_PORT' => $request['port'], 'REMOTE_ADDR' => '127.0.0.1',
		'REQUEST_METHOD' => $request['method'], 'REQUEST_URI' => $request['uri'], 'CONTENT_LENGTH' => (string)strlen(InputWrapper::$body)];
	foreach ($request['headers'] as $name => $value) {
		$name = strtoupper(str_replace('-', '_', $name));
		$server[$name === 'CONTENT_TYPE' ? 'CONTENT_TYPE' : 'HTTP_' . $name] = $value;
	}
	try {
		$packet = $router->dispatch($server)->packet();
	} catch (FormError $error) {
		$packet = $error->response()->packet();
	} catch (Throwable $error) {
		$packet = ['status' => 503, 'type' => 'application/json', 'headers' => [],
			'body' => ['error' => ['code' => 'unavailable', 'message' => 'Harness: ' . get_class($error) . ' ' . $error->getMessage()]]];
	}
	fwrite($out, json_encode($packet, JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
}
