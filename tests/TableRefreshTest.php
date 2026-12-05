<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Tables "Update now": the bogon lists and the refusal of every other table.
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Firewall\Automatic\BogonTables;
use FreeSense\Firewall\Diagnostics\TableDiagnostic;
use FreeSense\Http\Diagnostics\TableRefreshForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function tr(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function trThrows(callable $call, string $class): Throwable {
	try { $call(); } catch (Throwable $error) { tr($error instanceof $class, 'Unexpected ' . $error::class . ': ' . $error->getMessage()); return $error; }
	throw new RuntimeException("Expected $class");
}

tr(TableDiagnostic::refreshKind('bogons') === 'bogons' && TableDiagnostic::refreshKind('bogonsv6') === 'bogons'
	&& TableDiagnostic::refreshKind(UrlTables::tableName('Blocklist')) === 'url' && TableDiagnostic::refreshKind('sshguard') === null
	&& TableDiagnostic::refreshKind('fsurl_xyz') === null, 'Which tables can be updated.');

$base = realpath(sys_get_temp_dir()) . '/fs-table-refresh-' . bin2hex(random_bytes(8));
mkdir($base . '/store', 0700, true);
mkdir($base . '/state', 0700);
mkdir($base . '/shipped', 0700);
try {
	$store = new ConfigurationStore($base . '/store');
	$store->initialize();
	$ran = [];
	$exit = 0;
	$list4 = "# bogons\n0.0.0.0/8\n10.0.0.0/8\n";
	$command = static function (array $argv) use (&$ran, &$exit, &$list4): CommandOutput {
		$ran[] = $argv;
		if ($argv[1] === '/usr/bin/fetch' || $argv[0] === '/usr/bin/fetch') {
			if ($exit === 0) file_put_contents($argv[5], $list4);
		}
		return new CommandOutput($exit, '');
	};
	$bogons = new BogonTables($base . '/shipped', $base . '/state', $command);
	$form = new TableRefreshForm($bogons);
	$authorized = 0;
	$authorize = static function () use (&$authorized): null { ++$authorized; return null; };
	$input = static fn(array $body): array => FormInput::read(['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen(json_encode($body))],
		$form->schema(), json_encode($body, JSON_THROW_ON_ERROR));

	$result = $form->execute($store, $input(['table' => 'bogons']), $authorize);
	tr($authorized === 1 && $result['message'] === 'Updated: 2 entries.' && $result['table'] === 'bogons', 'The bogon list is downloaded: ' . json_encode($result));
	tr(trim((string)file_get_contents($base . '/state/bogons')) === "0.0.0.0/8\n10.0.0.0/8" && is_file($base . '/state/updated'), 'The list is stored.');
	tr(count(array_filter($ran, static fn(array $argv): bool => in_array('replace', $argv, true))) === 1, 'The live table is replaced from the list.');

	// A list of the wrong family or a failed download changes nothing and is reported.
	$ran = [];
	$list4 = "2001:db8::/32\n";
	$error = trThrows(fn() => $form->execute($store, ['table' => 'bogons'], $authorize), FormError::class);
	tr($error->status === 503 && trim((string)file_get_contents($base . '/state/bogons')) === "0.0.0.0/8\n10.0.0.0/8", 'An invalid list is refused and the stored one stays.');
	$exit = 1;
	$error = trThrows(fn() => $form->execute($store, ['table' => 'bogons'], $authorize), FormError::class);
	tr($error->status === 503, 'A failed download is reported.');
	$exit = 0;

	// Other tables cannot be updated; the grant is checked first and the request is validated.
	$ran = [];
	$error = trThrows(fn() => $form->execute($store, ['table' => 'sshguard'], $authorize), FormError::class);
	tr($error->status === 422 && isset($error->fields['table']) && $ran === [], 'Another table is refused.');
	$error = trThrows(fn() => $form->execute($store, ['table' => UrlTables::tableName('Gone')], $authorize), FormError::class);
	tr($error->status === 404, 'The table of a removed URL alias is gone.');
	trThrows(fn() => $form->execute($store, ['table' => 'bogons'], static function (): void { throw new RuntimeException('denied'); }), RuntimeException::class);
	foreach (['', 'bogons; x', str_repeat('a', 40)] as $table) {
		trThrows(fn() => $input(['table' => $table]), FormError::class);
	}
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($base);
}
echo "table refresh ok\n";
