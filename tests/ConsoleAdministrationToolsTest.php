<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Console option 12: service status and control, WAN and DHCP restarts and the package list and install, each behind a typed word. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ConsoleActions;
use FreeSense\Console\AdministrationTools;
use FreeSense\Console\FirewallRecovery;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\System\CommandOutput;
use FreeSense\System\ServiceController;
use FreeSense\System\ServiceInventory;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function toolsCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$dir = sys_get_temp_dir() . '/freesense-tools-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>fixture</hostname></system></freesense>');
	$log = [];
	$running = ['sshd' => true, 'dhcp4' => true];
	$run = static function (array $argv) use (&$log, &$running): CommandOutput {
		$command = implode(' ', array_slice($argv, 0, 5) === ['/usr/bin/timeout', '-f', '-k', '5', '90'] ? array_slice($argv, 5) : array_slice($argv, 4));
		$log[] = $command;
		return match (true) {
			str_ends_with($command, 'sshd onestop') => (function () use (&$running): CommandOutput { $running['sshd'] = false; return new CommandOutput(0, ''); })(),
			str_ends_with($command, 'sshd onestart'), str_ends_with($command, 'sshd onerestart') => (function () use (&$running): CommandOutput { $running['sshd'] = true; return new CommandOutput(0, ''); })(),
			str_ends_with($command, 'sshd onestatus') => new CommandOutput($running['sshd'] ? 0 : 1, ''),
			str_ends_with($command, 'dhcp4 apply') => new CommandOutput(0, ''),
			str_ends_with($command, 'dhcp4 status') => new CommandOutput(0, "DHCPv4 running with verified LAN binding.\n"),
			default => new CommandOutput(0, 'unknown'),
		};
	};
	$wan = 0;
	$installed = [];
	$tools = new AdministrationTools(
		new FirewallRecovery(new PolicyActivation($store, new ActivationJournal($dir), new TestPacketFilter())),
		new ServiceInventory($run), new ServiceController($run, new ServiceInventory($run)),
		static function () use (&$wan): array { $wan++; return ['The WAN was configured again.']; },
		static fn(): ?array => [['name' => 'FreeSense-pkg-Avahi', 'version' => '1.0', 'kind' => 'optional'], ['name' => 'nano', 'version' => '8.0', 'kind' => 'custom']],
		static function (string $name) use (&$installed): string {
			if ($name === 'bad name') throw new InvalidField('name', 'Invalid package name.');
			$installed[] = $name;
			return 'job';
		},
		static fn(): string => 'Last package operation: succeeded');
	$say = static fn(string ...$answers): Closure => static function (string $prompt) use (&$answers): ?string { return array_shift($answers); };

	toolsCheck(str_contains($tools->open($say('')), 'Left the administration tools'), 'An empty choice leaves.');
	toolsCheck(str_contains($tools->open($say('1')), 'No policy has been confirmed'), 'Choice 1 is the firewall policy recovery.');
	$status = $tools->open($say('2'));
	toolsCheck(str_contains($status, 'sshd') && str_contains($status, 'Running') && str_contains($status, 'dhcp4'), 'Service status lists the services: ' . $status);

	$log = [];
	toolsCheck(str_contains($tools->open($say('3', 'sshd stop')), 'stopped') && !$running['sshd'], 'Stop.');
	toolsCheck(str_contains($tools->open($say('3', 'sshd start')), 'running') && $running['sshd'], 'Start.');
	toolsCheck(str_contains($tools->open($say('3', 'sshd restart')), 'running'), 'Restart.');
	$count = count($log);
	foreach (['', 'nope restart', 'sshd reload', 'ppp stop', 'sshd'] as $bad) {
		$answer = $tools->open($say('3', $bad));
		toolsCheck(count($log) === $count && (str_contains($answer, 'cancelled') || str_contains($answer, 'Choose a listed service')), "'$bad' ran a command: $answer");
	}

	toolsCheck($wan === 0 && str_contains($tools->open($say('4', 'yes')), 'cancelled') && $wan === 0, 'WAN restart needs the word.');
	toolsCheck(str_contains($tools->open($say('4', 'RESTART WAN')), 'The WAN was configured again.') && $wan === 1, 'WAN restart.');
	$log = [];
	toolsCheck(str_contains($tools->open($say('5', 'no')), 'cancelled') && $log === [], 'DHCP restart needs the word.');
	toolsCheck(str_contains($tools->open($say('5', 'RESTART DHCP')), 'restarted') && in_array('/usr/local/sbin/freesense-dhcp4 apply', $log, true), 'DHCP restart.');

	$list = $tools->open($say('6'));
	toolsCheck(str_contains($list, 'FreeSense-pkg-Avahi') && str_contains($list, 'nano') && str_contains($list, 'Last package operation'), 'Package list: ' . $list);
	toolsCheck(str_contains($tools->open($say('7', '')), 'cancelled') && $installed === [], 'An empty name cancels.');
	toolsCheck(str_contains($tools->open($say('7', 'bad name')), 'Invalid package name') && $installed === [], 'A refused name reaches nothing.');
	toolsCheck(str_contains($tools->open($say('7', 'nano')), 'started') && $installed === ['nano'], 'Install.');
	echo "Console administration tools passed.\n";
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) unlink($entry);
	}
	@rmdir($dir);
}
