<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ChangeAttribution;
use FreeSense\Console\ConsoleActions;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function caCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

putenv('SUDO_USER=alice');
ChangeAttribution::beginLocal('cli', 'freesense-config assign-opt');
$note = ChangeAttribution::current();
caCheck($note === ['user' => 'alice@cli', 'description' => 'freesense-config assign-opt'] && ChangeAttribution::valid($note), 'A sudo user is the author of a CLI change.');
ChangeAttribution::end();

putenv('SUDO_USER=bad user;rm');
ChangeAttribution::beginLocal('console', 'Console menu option 2');
$note = ChangeAttribution::current();
caCheck(preg_match('/\A[A-Za-z0-9._-]+@console\z/', $note['user']) === 1, 'An unusable SUDO_USER falls back to the process account.');
ChangeAttribution::end();

putenv('SUDO_USER');
caCheck(ChangeAttribution::current() === null, 'No attribution outside a change.');

// The console menu closes its attribution, also when the action fails.
$actions = new ConsoleActions(command: static fn(): string => throw new RuntimeException('failed'));
try {
	$actions->run(7, '192.0.2.1');
} catch (Throwable) {
}
caCheck(ChangeAttribution::current() === null, 'The console action must end its attribution.');
echo "ChangeAttributionLocalTest: ok\n";
