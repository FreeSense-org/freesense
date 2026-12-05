<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Kill states by address and pair (Diagnostics > States) and per gateway (Status > Gateways, Gateway Groups).
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Http\Diagnostics\KillStatesForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Routing\GatewayStatesForm;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function ks(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function ksThrows(callable $call, string $class): Throwable {
	try { $call(); } catch (Throwable $error) { ks($error instanceof $class, 'Unexpected ' . $error::class . ': ' . $error->getMessage()); return $error; }
	throw new RuntimeException("Expected $class");
}

$ran = [];
$exit = 0;
$pfctl = new Pfctl(static function (array $argv) use (&$ran, &$exit): CommandOutput { $ran[] = $argv; return new CommandOutput($exit, ''); });

// 1. One address ends the states from and to it; a network works the same; the family picks the "any" address.
$pfctl->killStates('192.0.2.7');
ks($ran === [['/sbin/pfctl', '-k', '192.0.2.7'], ['/sbin/pfctl', '-k', '0.0.0.0/0', '-k', '192.0.2.7']], 'One IPv4 address kills both directions.');
$ran = [];
$pfctl->killStates('2001:db8::/32');
ks($ran === [['/sbin/pfctl', '-k', '2001:db8::/32'], ['/sbin/pfctl', '-k', '::/0', '-k', '2001:db8::/32']], 'An IPv6 network kills both directions.');
$ran = [];
$pfctl->killStates('192.0.2.7', '198.51.100.0/24');
ks($ran === [['/sbin/pfctl', '-k', '192.0.2.7', '-k', '198.51.100.0/24'], ['/sbin/pfctl', '-k', '198.51.100.0/24', '-k', '192.0.2.7']], 'A pair kills both directions.');

// 2. Nothing but literal addresses reaches pfctl.
$ran = [];
foreach ([['example.org'], ['192.0.2.7; reboot'], ['fe80::1%em0'], ['192.0.2.7/24'], ['192.0.2.7', '2001:db8::1'], ['192.0.2.7', 'any'], ['-F']] as $arguments) {
	ksThrows(fn() => $pfctl->killStates(...$arguments), InvalidArgumentException::class);
}
ks($ran === [], 'A refused address never runs a command.');
$exit = 1;
ksThrows(fn() => $pfctl->killStates('192.0.2.7'), RuntimeException::class);
$exit = 0;

// 3. The commands: schema limits, validation, and the grant check before the native command.
$directory = realpath(sys_get_temp_dir()) . '/fs-kill-states-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$authorized = 0;
	$authorize = static function () use (&$authorized): null { ++$authorized; return null; };
	$ran = [];
	$kill = new KillStatesForm($pfctl);
	ks($kill->schema()['fields']['source']['required'] === true && $kill->schema()['fields']['destination']['required'] === false, 'Schema fields.');
	$read = static fn(object $command, array|string $body, array $server = []): array => FormInput::read(
		$server + ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen(is_string($body) ? $body : json_encode($body))],
		$command->schema(), is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR));
	$values = $read($kill, ['source' => '192.0.2.7']);
	ks($kill->execute($store, $values, $authorize)['message'] !== '' && $authorized === 1 && count($ran) === 2, 'Kill by address.');
	$ran = [];
	$kill->execute($store, $read($kill, ['source' => '192.0.2.7', 'destination' => '198.51.100.9']), $authorize);
	ks($ran[0] === ['/sbin/pfctl', '-k', '192.0.2.7', '-k', '198.51.100.9'], 'Kill by pair.');
	foreach ([['source' => 'example.org'], ['source' => '192.0.2.1 -f'], ['destination' => '192.0.2.1'], ['source' => '192.0.2.1', 'extra' => 1], '{}'] as $body) {
		$error = ksThrows(fn() => $read($kill, $body), FormError::class);
		ks($error->status === 422, 'An invalid request is refused with 422: ' . json_encode($body));
	}
	$error = ksThrows(fn() => $kill->execute($store, ['source' => '192.0.2.7', 'destination' => '2001:db8::1'], $authorize), FormError::class);
	ks($error->status === 422 && isset($error->fields['source']), 'Mixed families are refused.');
	$exit = 1;
	$error = ksThrows(fn() => $kill->execute($store, ['source' => '192.0.2.7'], $authorize), FormError::class);
	ks($error->status === 503, 'A failing pfctl is reported.');
	$exit = 0;

	$ran = [];
	$gateway = new GatewayStatesForm($pfctl, static fn(): array => ['203.0.113.254', '2001:db8::fe']);
	ks($gateway->execute($store, ['gateway' => '203.0.113.254'], $authorize)['message'] !== ''
		&& $ran === [['/sbin/pfctl', '-M', '-k', 'gateway', '-k', '203.0.113.254']], 'Kill the states of a gateway.');
	$ran = [];
	$error = ksThrows(fn() => $gateway->execute($store, ['gateway' => '203.0.113.99'], $authorize), FormError::class);
	ks($error->status === 404 && $ran === [], 'Only the address of a configured gateway is accepted.');
	$before = $authorized;
	ksThrows(fn() => $gateway->execute($store, ['gateway' => '203.0.113.254'], static function (): void { throw new RuntimeException('denied'); }), RuntimeException::class);
	ks($authorized === $before && $ran === [], 'A refused grant stops before pfctl.');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($directory);
}
echo "kill states ok\n";
