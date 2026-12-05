<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use DomainException;
use FreeSense\Tui\TextWidth;
use FreeSense\System\ServiceCatalog;
use FreeSense\System\ServiceController;
use FreeSense\System\ServiceInventory;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * Console option 12, Administration tools: firewall policy recovery plus the recovery work the pinned pfSsh.php playback sessions
 * offered an operator without the WebUI (svc, restartallwan, restartdhcpd, listpkg, installpkg). Every action that changes
 * something asks for a typed word first.
 */
final readonly class AdministrationTools {
	public const string RESTART_WAN = 'RESTART WAN';
	public const string RESTART_DHCP = 'RESTART DHCP';

	/**
	 * @param Closure(): list<string> $restartWan applies the saved WAN settings again; returns notes
	 * @param Closure(): ?list<array{name:string,version:string,kind:string}> $listPackages null when pkg is unavailable
	 * @param Closure(string): string $installPackage starts the install job; throws with a sentence a person can read
	 * @param Closure(): string $packageJob one line about the running or last package operation
	 */
	public function __construct(private FirewallRecovery $firewall, private ServiceInventory $inventory, private ServiceController $services,
		private Closure $restartWan, private Closure $listPackages, private Closure $installPackage, private Closure $packageJob,
		private ConsoleText $text = new ConsoleText()) {}

	/** @param callable(string): ?string $ask presents a prompt and reads one line from the physical terminal */
	public function open(callable $ask): string {
		$t = $this->text;
		$choice = $ask(implode("\n", [$t->t('Administration tools'),
			'  1  ' . $t->t('Firewall policy recovery'), '  2  ' . $t->t('Service status'), '  3  ' . $t->t('Start, stop or restart a service'),
			'  4  ' . $t->t('Restart the WAN interfaces'), '  5  ' . $t->t('Restart the DHCP server'), '  6  ' . $t->t('Installed packages'),
			'  7  ' . $t->t('Install a package'), $t->t('Choose a number, or press Enter to leave.')]));
		return match ($choice) {
			'1' => $this->firewall->open($ask),
			'2' => $this->status(),
			'3' => $this->service($ask),
			'4' => $this->wan($ask),
			'5' => $this->dhcp($ask),
			'6' => $this->packages(),
			'7' => $this->install($ask),
			default => $t->t('Left the administration tools.'),
		};
	}

	private function status(): string {
		$t = $this->text;
		$lines = [TextWidth::pad($t->t('Service'), 16) . TextWidth::pad($t->t('Name'), 24) . $t->t('State')];
		foreach ($this->inventory->snapshot() as $row) {
			$lines[] = TextWidth::pad($row['id'], 16) . TextWidth::pad($t->t($row['name']), 24) . $t->t(ucfirst($row['state']));
		}
		return implode("\n", $lines);
	}

	private function service(callable $ask): string {
		$t = $this->text;
		$ids = implode(' ', ServiceCatalog::ids());
		$reply = trim((string)$ask($t->t('Services: {ids}', ['ids' => $ids]) . "\n"
			. $t->t('Type the service and the action, for example: {example}. Press Enter to cancel.', ['example' => 'sshd restart'])));
		if ($reply === '') {
			return $t->t('Service action cancelled.');
		}
		if (preg_match('/\A([a-z0-9-]{1,32})\s+(start|stop|restart)\z/D', $reply, $match) !== 1 || !ServiceCatalog::known($match[1])
			|| !in_array($match[2], ServiceCatalog::describe($match[1])['actions'], true)) {
			return $t->t('Choose a listed service and one of the actions it offers.');
		}
		try {
			$state = $this->services->control($match[1], $match[2]);
		} catch (RuntimeException|InvalidArgumentException) {
			return $t->t('The {service} service did not reach the state the action asks for. Check its settings.', ['service' => $match[1]]);
		}
		return $state === 'running' ? $t->t('The {service} service is running.', ['service' => $match[1]]) : $t->t('The {service} service is stopped.', ['service' => $match[1]]);
	}

	private function wan(callable $ask): string {
		$t = $this->text;
		if ($ask($t->t('Type {word} to apply the saved WAN settings again. Connections through the WAN are interrupted briefly.', ['word' => self::RESTART_WAN])) !== self::RESTART_WAN) {
			return $t->t('WAN restart cancelled.');
		}
		try {
			$notes = ($this->restartWan)();
		} catch (RuntimeException|DomainException) {
			return $t->t('The WAN interfaces could not be restarted.');
		}
		return implode("\n", [$t->t('The WAN interfaces were restarted.'), ...array_map($t->message(...), $notes)]);
	}

	private function dhcp(callable $ask): string {
		$t = $this->text;
		if ($ask($t->t('Type {word} to restart the DHCP server.', ['word' => self::RESTART_DHCP])) !== self::RESTART_DHCP) {
			return $t->t('DHCP restart cancelled.');
		}
		try {
			$this->services->control('dhcp4', 'restart');
		} catch (RuntimeException|InvalidArgumentException) {
			return $t->t('The DHCP server did not start. Check the DHCP settings.');
		}
		return $t->t('The DHCP server was restarted.');
	}

	private function packages(): string {
		$t = $this->text;
		$rows = ($this->listPackages)();
		if ($rows === null) {
			return $t->t('The package tools are not available on this system.');
		}
		$lines = [$t->t('Installed packages ({count})', ['count' => count($rows)]), ($this->packageJob)()];
		foreach ($rows as $row) {
			$lines[] = TextWidth::pad($row['name'], 40) . TextWidth::pad($row['version'], 16) . $t->t($row['kind']);
		}
		return implode("\n", array_filter($lines, static fn(string $line): bool => $line !== ''));
	}

	private function install(callable $ask): string {
		$t = $this->text;
		$name = trim((string)$ask($t->t('Package name to install. Press Enter to cancel.')));
		if ($name === '') {
			return $t->t('Package install cancelled.');
		}
		try {
			($this->installPackage)($name);
		} catch (InvalidField|DomainException|RuntimeException $error) {
			return $t->message($error->getMessage());
		}
		return $t->t('The install of {name} started in the background. Check Installed packages for the result.', ['name' => $name]);
	}
}
