<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Admin\AdminAccessApplier;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Admin\ConsoleFacts;
use FreeSense\System\ApplyStep;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\StepFailure;
use FreeSense\System\Ssh\SerialConsoleService;
use FreeSense\System\Ssh\SerialConsoleSettings;
use FreeSense\System\Ssh\SshdConfig;
use FreeSense\System\Ssh\SshdService;
use FreeSense\System\Ssh\SshdSettings;
use FreeSense\System\Ssh\SshGuardService;
use FreeSense\System\Ssh\SshGuardSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function sshCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** A host with fixed sshd, service and sshguard behaviour. Every command and probe is recorded. */
final class SshFakeHost {
	public array $calls = [];
	public bool $configValid = true;
	public bool $running = false;
	public bool $guardRunning = false;
	public bool $restartFails = false;
	/** @var array<int,bool> */
	public array $answering = [];
	public bool $answerByDefault = true;
	public array $busy = [];
	public ?string $configSeenByCheck = null;

	public function command(): Closure {
		return function (array $argv): CommandOutput {
			$this->calls[] = implode(' ', array_slice($argv, 1));
			if ($argv[0] === '/usr/sbin/sshd') {
				$this->configSeenByCheck = is_file($argv[3]) ? (string)file_get_contents($argv[3]) : null;
				return new CommandOutput($this->configValid ? 0 : 255, '');
			}
			[$unused, $name, $verb] = $argv;
			if ($name === 'sshguard') {
				return new CommandOutput(match ($verb) { 'onestatus' => $this->guardRunning ? 0 : 1, 'onerestart' => $this->restartFails ? 1 : 0, default => 1 }, '');
			}
			return new CommandOutput(match ($verb) {
				'onestatus' => $this->running ? 0 : 1, 'start' => 0, 'reload' => 0, 'enable' => 0, 'disable' => 0, 'onestop' => 0, default => 1,
			}, '');
		};
	}

	public function answers(): Closure {
		return fn(int $port): bool => $this->answering[$port] ?? $this->answerByDefault;
	}

	public function portFree(): Closure {
		return fn(int $port): bool => !in_array($port, $this->busy, true);
	}
}

$root = sys_get_temp_dir() . '/fs-ssh-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$read = static fn(string $path): ?string => is_file($root . $path) ? (string)file_get_contents($root . $path) : null;
try {
	// 1. The rendered files: own directives first, the system file included last, nothing else.
	$default = SshdConfig::render(new SshdSettings(true));
	sshCheck(str_contains($default, "Port 22\n") && str_contains($default, "AuthenticationMethods any\n") && str_contains($default, "AllowAgentForwarding no\n")
		&& str_contains($default, "PermitRootLogin yes\n") && str_ends_with($default, "Include /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config.freesense_totp\n"), 'Default sshd configuration');
	$keyOnly = SshdConfig::render(new SshdSettings(true, 2222, SshdSettings::KEY_ONLY, true));
	sshCheck(str_contains($keyOnly, "Port 2222\n") && str_contains($keyOnly, "PasswordAuthentication no\n") && str_contains($keyOnly, "KbdInteractiveAuthentication no\n")
		&& str_contains($keyOnly, "AuthenticationMethods publickey\n") && str_contains($keyOnly, "PermitRootLogin prohibit-password\n")
		&& str_contains($keyOnly, "AllowAgentForwarding yes\n"), 'Key only configuration');
	$both = SshdConfig::render(new SshdSettings(true, 22, SshdSettings::BOTH));
	sshCheck(str_contains($both, "AuthenticationMethods publickey,password\n") && str_contains($both, "PasswordAuthentication yes\n"), 'Both configuration');
	sshCheck(SshdConfig::rc() === "# Managed by FreeSense.\nsshd_flags=\"-f /etc/ssh/sshd_config.freesense\"\n", 'rc drop-in');
	foreach ([[0, 'disabled'], [65536, 'disabled'], [22, 'other']] as [$port, $mode]) {
		try {
			new SshdSettings(true, $port, $mode);
			throw new RuntimeException('Accepted invalid sshd settings.');
		} catch (InvalidArgumentException) {
		}
	}

	// 2. Enable while stopped: validate the candidate, write, enable, start, wait for the banner.
	$host = new SshFakeHost();
	$service = new SshdService($host->command(), $host->answers(), $host->portFree(), $root);
	$step = $service->apply(new SshdSettings(true), new SshdSettings(false));
	sshCheck($step->ok && $step->step === 'sshd' && str_contains($step->detail, 'port 22'), 'Enable result');
	sshCheck($host->calls === ['-t -f ' . $root . '/etc/ssh/sshd_config.freesense.new', 'sshd onestatus', 'sshd enable', 'sshd start'],
		'Enable calls: ' . implode(' | ', $host->calls));
	sshCheck($host->configSeenByCheck === $default, 'sshd -t checks the exact new text');
	sshCheck($read(SshdConfig::FILE) === $default && $read(SshdConfig::RC_FILE) === SshdConfig::rc() && $read(SshdConfig::FILE . '.new') === null,
		'Files installed, candidate removed');

	// 3. A running daemon re-reads its file; the new port must be free and must answer.
	$host = new SshFakeHost();
	$host->running = true;
	$service = new SshdService($host->command(), $host->answers(), $host->portFree(), $root);
	$service->apply(new SshdSettings(true, 2222, SshdSettings::KEY_ONLY), new SshdSettings(true));
	sshCheck(end($host->calls) === 'sshd reload' && !in_array('sshd start', $host->calls, true), 'A running daemon is reloaded, not restarted');
	sshCheck($read(SshdConfig::FILE) === $keyOnly || str_contains((string)$read(SshdConfig::FILE), 'Port 2222'), 'New port written');

	// 4. sshd refuses the candidate: nothing changes and no service command runs.
	$before = $read(SshdConfig::FILE);
	$host = new SshFakeHost();
	$host->configValid = false;
	$service = new SshdService($host->command(), $host->answers(), $host->portFree(), $root);
	try {
		$service->apply(new SshdSettings(true, 2200), new SshdSettings(true, 2222, SshdSettings::KEY_ONLY));
		throw new RuntimeException('Applied a refused configuration.');
	} catch (StepFailure $failure) {
		sshCheck(str_contains($failure->getMessage(), 'Nothing was changed'), 'Refusal message');
	}
	sshCheck($read(SshdConfig::FILE) === $before && count($host->calls) === 1 && $read(SshdConfig::FILE . '.new') === null, 'A refused configuration changes nothing');

	// 5. A port another process holds is refused before anything changes.
	$host = new SshFakeHost();
	$host->busy = [8443];
	$service = new SshdService($host->command(), $host->answers(), $host->portFree(), $root);
	try {
		$service->apply(new SshdSettings(true, 8443), new SshdSettings(true, 2222, SshdSettings::KEY_ONLY));
		throw new RuntimeException('Took a busy port.');
	} catch (StepFailure $failure) {
		sshCheck(str_contains($failure->getMessage(), 'already listens'), 'Busy port message');
	}
	sshCheck($read(SshdConfig::FILE) === $before && !in_array('sshd reload', $host->calls, true), 'A busy port changes nothing');

	// 6. The new port never answers: the previous files come back and the previous daemon is told to read them.
	$host = new SshFakeHost();
	$host->running = true;
	$host->answering = [2300 => false, 2222 => true];
	$service = new SshdService($host->command(), $host->answers(), $host->portFree(), $root);
	try {
		$service->apply(new SshdSettings(true, 2300, SshdSettings::KEY_ONLY), new SshdSettings(true, 2222, SshdSettings::KEY_ONLY));
		throw new RuntimeException('Kept a service that does not answer.');
	} catch (StepFailure $failure) {
		sshCheck(str_contains($failure->getMessage(), 'previous settings were restored'), 'Rollback message');
	}
	sshCheck($read(SshdConfig::FILE) === $before, 'The previous configuration is back');
	sshCheck(array_slice($host->calls, -4) === ['sshd reload', 'sshd onestatus', 'sshd enable', 'sshd reload'],
		'The previous daemon reads its file again: ' . implode(' | ', $host->calls));
	sshCheck(!str_contains(json_encode($failure->getMessage()), $root), 'No path in the message');

	// 7. Disable: stop, disable, nothing is validated or probed.
	$host = new SshFakeHost();
	$host->running = true;
	$service = new SshdService($host->command(), $host->answers(), $host->portFree(), $root);
	$step = $service->apply(new SshdSettings(false), new SshdSettings(true, 2222, SshdSettings::KEY_ONLY));
	sshCheck($host->calls === ['sshd onestatus', 'sshd onestop', 'sshd disable'] && str_contains($step->detail, 'stopped'), 'Disable calls: ' . implode(' | ', $host->calls));

	// 8. Login protection: files, validation, restart only a running guard, rollback of the files.
	$guardSettings = new SshGuardSettings(40, 300, 3600, ['192.0.2.0/24', '2001:db8::1']);
	$text = SshGuardService::render($guardSettings);
	sshCheck(str_contains($text, "THRESHOLD=40\n") && str_contains($text, "BLOCK_TIME=300\n") && str_contains($text, "DETECTION_TIME=3600\n")
		&& str_contains($text, 'WHITELIST_FILE=' . SshGuardService::PASS_LIST . "\n"), 'sshguard configuration');
	sshCheck(SshGuardService::passList($guardSettings) === "192.0.2.0/24\n2001:db8::1\n" && SshGuardService::passList(new SshGuardSettings()) === '', 'Pass list file');
	$host = new SshFakeHost();
	$guard = new SshGuardService($host->command(), $root);
	$guard->apply($guardSettings);
	sshCheck($read(SshGuardService::CONFIG) === $text && $host->calls === ['sshguard onestatus'], 'A stopped guard is never started');
	$host->guardRunning = true;
	$guard->apply(new SshGuardSettings(50));
	sshCheck(end($host->calls) === 'sshguard onerestart', 'A running guard is restarted');
	$host->restartFails = true;
	try {
		$guard->apply($guardSettings);
		throw new RuntimeException('Kept a guard that did not restart.');
	} catch (StepFailure) {
	}
	sshCheck(str_contains((string)$read(SshGuardService::CONFIG), "THRESHOLD=50\n") && $read(SshGuardService::PASS_LIST) === '', 'Guard files rolled back');
	foreach ([[0], [1, 0], [1, 1, 31536001], [30, 120, 1800, ['not an address']], [30, 120, 1800, ['10.0.0.1', '10.0.0.1']], [30, 120, 1800, ['10.0.0.1 -x']]] as $bad) {
		try {
			new SshGuardSettings(...$bad);
			throw new RuntimeException('Accepted invalid login protection settings.');
		} catch (InvalidArgumentException) {
		}
	}

	// 9. Serial console: a FreeSense-owned loader drop-in that exists only while enabled; loader.conf is untouched.
	$serial = new SerialConsoleService($root);
	$serial->apply(new SerialConsoleSettings(true, '57600', 'serial'));
	$drop = (string)$read(SerialConsoleService::FILE);
	sshCheck(str_contains($drop, 'comconsole_speed="57600"') && str_contains($drop, 'console="comconsole,vidconsole"')
		&& str_contains($drop, 'boot_multicons="YES"'), 'Serial primary');
	$serial->apply(new SerialConsoleSettings(true, '115200', 'video'));
	sshCheck(str_contains((string)$read(SerialConsoleService::FILE), 'console="vidconsole,comconsole"'), 'Video primary');
	$step = $serial->apply(new SerialConsoleSettings(false));
	sshCheck($read(SerialConsoleService::FILE) === null && str_contains($step->detail, 'next restart') && $read('/boot/loader.conf') === null, 'Serial off removes the drop-in only');
	foreach ([['9', 'video'], ['9600', 'both']] as [$speed, $primary]) {
		try {
			new SerialConsoleSettings(true, $speed, $primary);
			throw new RuntimeException('Accepted invalid serial settings.');
		} catch (InvalidArgumentException) {
		}
	}
	sshCheck((new ConsoleFacts(static fn(): string => 'comconsole,vidconsole'))->primary() === 'serial'
		&& (new ConsoleFacts(static fn(): string => 'vidconsole'))->primary() === 'video'
		&& (new ConsoleFacts(static fn(): ?string => null))->primary() === 'video'
		&& (new ConsoleFacts(static fn() => throw new RuntimeException('no helper')))->primary() === 'video', 'Active primary console');

	// 10. The applier applies only what changed, and undoes the earlier steps when a later one fails.
	$doc = FreeSense\Config\ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>edge</hostname></system></freesense>');
	$base = AdminAccessConfig::stored($doc);
	$host = new SshFakeHost();
	$applier = new AdminAccessApplier(new SshdService($host->command(), $host->answers(), $host->portFree(), $root),
		new SshGuardService($host->command(), $root), new SerialConsoleService($root));
	sshCheck($applier->apply($base, $base, 'video') === [] && $host->calls === [], 'Nothing changed, nothing applied');
	$next = ['enableserial' => true, 'serialspeed' => '38400', 'sshguard_threshold' => 60, 'enablesshd' => true, 'sshport' => 2201] + $base;
	$steps = $applier->apply($base, $next, 'video');
	sshCheck(array_map(static fn(ApplyStep $step): string => $step->step, $steps) === ['serial', 'sshguard', 'sshd'], 'Apply order: files first, secure shell last');
	sshCheck(str_contains((string)$read(SerialConsoleService::FILE), '38400') && str_contains((string)$read(SshGuardService::CONFIG), 'THRESHOLD=60'), 'Earlier steps applied');
	$host->configValid = false;
	$worse = ['enableserial' => false, 'sshguard_threshold' => 90, 'sshport' => 2202] + $next;
	try {
		$applier->apply($next, $worse, 'video');
		throw new RuntimeException('Applied although sshd refused.');
	} catch (StepFailure) {
	}
	sshCheck(str_contains((string)$read(SerialConsoleService::FILE), '38400') && str_contains((string)$read(SshGuardService::CONFIG), 'THRESHOLD=60'),
		'Earlier steps undone after a later failure');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($root);
}
// The physical console keeps the serial speed the loader used for this start, which carries Serial Speed of Admin Access.
{
	$speed = \FreeSense\System\Ssh\SerialConsoleSettings::bootSpeed(...);
	if ($speed("57600\n") !== '57600' || $speed('') !== '115200' || $speed('junk') !== '115200'
		|| !str_contains((string)file_get_contents(dirname(__DIR__) . '/src/usr/local/sbin/freesense-console'), "SerialConsoleSettings::bootSpeed(CommandOutput::read(['/bin/kenv', '-q', 'comconsole_speed'], 64)->stdout)")) {
		throw new RuntimeException('The serial console speed is not followed.');
	}
}

echo "Secure shell rendering, validation, apply and rollback, login protection, serial console drop-in and applier order passed.\n";
