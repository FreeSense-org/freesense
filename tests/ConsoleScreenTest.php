<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Console\ConsoleDashboard;
use FreeSense\Console\FullScreenConsole;
use FreeSense\Tui\Keyboard;
use FreeSense\Tui\Theme;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkConsole(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** Keys come from a queue; the string "timeout" makes poll() return null, like a quiet five seconds. */
final class ConsoleKeys implements Keyboard {
	public int $polls = 0;
	/** @param list<string> $keys */
	public function __construct(private array $keys) {}
	public function read(): string {
		if ($this->keys === []) throw new RuntimeException('The terminal closed.');
		return array_shift($this->keys);
	}
	public function pending(): bool { return false; }
	public function poll(float $seconds): ?string {
		$this->polls++;
		$key = $this->read();
		return $key === 'timeout' ? null : $key;
	}
}

function consoleRows(array $frames): array {
	// Frames carry only the rows that changed, so replay them in order to get the screen.
	$screen = [];
	foreach ($frames as $frame) {
		$parts = preg_split('/\e\[([0-9]+);1H/', (string)$frame, -1, PREG_SPLIT_DELIM_CAPTURE);
		for ($i = 1; $i + 1 < count($parts); $i += 2) {
			$screen[(int)$parts[$i] - 1] = rtrim((string)preg_replace('/\e\[[0-9;?]*[A-Za-z]/', '', $parts[$i + 1]));
		}
	}
	ksort($screen);
	return array_values($screen);
}

function consoleScreen(array $keys, bool $unicode = true, int $cols = 100, int $rows = 30, ?array &$frames = null, ?ConsoleKeys &$source = null): FullScreenConsole {
	$frames = [];
	$source = new ConsoleKeys($keys);
	return new FullScreenConsole($source, static function (string $out) use (&$frames): void { $frames[] = $out; }, $cols, $rows, new Theme($unicode, $unicode));
}

$snapshot = ['hostname' => 'fw-ufs.home.arpa', 'firmware' => 'UEFI', 'uptime' => '0d 1h 2m', 'configuration' => 'Loaded', 'administrator' => 'set',
	'gateways' => ['IPv4 198.51.100.2'], 'firewall' => 'PF enabled  Policy d9a606cd75ad active and confirmed', 'fleet' => null,
	'interfaces' => [['role' => 'WAN', 'device' => 'em0', 'link' => 'active',
		'addresses' => ['198.51.100.155/24', 'fe80::20c:29ff:fec0:5395/64', 'extra'], 'mtu' => 1500, 'mac' => 'aa'],
		['role' => 'LAN', 'device' => 'em1', 'link' => 'active', 'addresses' => ['192.0.2.50/24'], 'mtu' => 1500, 'mac' => 'bb'],
		['role' => '-', 'device' => 'enc0', 'link' => 'down', 'addresses' => [], 'mtu' => 1500, 'mac' => 'cc']]];
$refreshed = 0;
$refresh = static function () use ($snapshot, &$refreshed): array { $refreshed++; return $snapshot; };
$available = array_fill(0, 19, true);
$available[4] = false;
$available[16] = false;

// The menu: the overview on the left, the actions on the right.
$screen = consoleScreen(['down', 'enter'], true, 100, 30, $frames);
checkConsole($screen->menu($snapshot, $available, $refresh) === '2', 'Down from the first highlighted action then Enter picks action 2.');
$all = implode("\n", consoleRows($frames));
checkConsole(str_contains($all, 'fw-ufs.home.arpa') && str_contains($all, 'Up: 0d 1h 2m') && str_contains($all, 'Admin +')
	&& str_contains($all, 'IPv4 198.51.100.2'), 'The overview shows the host, uptime, administrator state and gateway.');
checkConsole(str_contains($all, 'd9a606cd75ad') && str_contains($all, 'WAN') && str_contains($all, 'em0') && str_contains($all, '198.51.100.155/24')
	&& str_contains($all, 'Unassigned'), 'The overview shows the firewall policy and every interface with its addresses.');
checkConsole(str_contains($all, 'Set interface IP address') && str_contains($all, 'Factory reset *') && str_contains($all, 'unavailable here'),
	'The actions are listed and unavailable ones are marked.');
checkConsole(str_contains(implode('', $frames), "\e[0;38;5;208m┌") && str_contains(implode('', $frames), "\e[0;30;48;5;208m"), 'The orange frame and highlight are used.');
$rows = consoleRows($frames);
checkConsole(count($rows) === 30 && str_starts_with($rows[0], '┌') && str_starts_with($rows[29], '└'), 'The frame fills the screen.');

// Digits go to an action, letters pick the shortcuts, Enter takes the highlighted row.
checkConsole(consoleScreen(['1', '2', 'enter'])->menu($snapshot, $available, $refresh) === '12', 'Two digits go to action 12.');
checkConsole(consoleScreen(['1', '8', 'enter'])->menu($snapshot, $available, $refresh) === '18', 'Action 18 can be typed.');
checkConsole(consoleScreen(['9', '9', 'enter'])->menu($snapshot, $available, $refresh) === '9', 'A number above 18 starts over with the last digit.');
checkConsole(consoleScreen(['n'])->menu($snapshot, $available, $refresh) === 'n', 'N is network details.');
checkConsole(consoleScreen(['B'])->menu($snapshot, $available, $refresh) === 'b', 'B is boot history, either case.');
checkConsole(consoleScreen(['up', 'up', 'enter'])->menu($snapshot, $available, $refresh) === 'b', 'Up from the first row wraps to the last.');
checkConsole(consoleScreen(['end', 'enter'])->menu($snapshot, $available, $refresh) === 'b', 'End goes to the last row.');
checkConsole(consoleScreen(['home', 'enter'])->menu($snapshot, $available, $refresh) === '0', 'Home goes to Logout.');

// The overview refreshes by itself when no key arrives, and on R.
$refreshed = 0;
$screen = consoleScreen(['timeout', 'timeout', 'r', 'enter'], true, 100, 30, $frames, $source);
$screen->menu($snapshot, $available, $refresh);
checkConsole($refreshed === 3 && $source->polls === 4, 'The overview refreshes after a quiet interval and on R.');

// A snapshot with trouble: no administrator password and no default route are called out.
$trouble = ['administrator' => 'unset', 'gateways' => []] + $snapshot;
consoleScreen(['enter'], true, 100, 30, $frames)->menu($trouble, $available, $refresh, 'Set the administrator password with action 18.');
$all = implode("\n", consoleRows($frames));
checkConsole(str_contains($all, 'Admin !') && str_contains($all, 'No default route')
	&& str_contains($all, 'Set the administrator password with action 18.'), 'Missing administrator and route are shown.');

// Questions and results.
$screen = consoleScreen(['a', 'b', 'enter'], true, 100, 30, $frames);
checkConsole($screen->input("Choose the physical LAN device.\nAn empty line cancels.") === 'ab', 'A text answer.');
$all = implode("\n", consoleRows($frames));
checkConsole(str_contains($all, 'Choose the physical LAN device.') && str_contains($all, 'Enter accept'), 'The prompt and its hints are shown.');
checkConsole(consoleScreen(['esc'])->input('Name') === null, 'Esc cancels a question.');
$screen = consoleScreen(['s', '3', 'c', 'enter'], true, 100, 30, $frames);
checkConsole($screen->input('Password', true) === 's3c', 'A hidden answer.');
$painted = implode('', array_map(static fn($f) => (string)preg_replace('/\e\[[0-9;?]*[A-Za-z]/', '', $f), $frames));
checkConsole(!str_contains($painted, 's3c') && str_contains($painted, '***'), 'A hidden answer is never painted.');
$long = implode("\n", array_map(static fn(int $i): string => "Line $i of the result", range(1, 40)));
$screen = consoleScreen(['down', 'down', 'down', 'enter'], true, 100, 30, $frames);
$screen->show($long, 'Network details');
$all = implode("\n", consoleRows($frames));
checkConsole(str_contains($all, 'Network details') && str_contains($all, 'Line 4 of the result') && !str_contains($all, 'Line 1 of the result')
	&& str_contains($all, 'Up/Down scroll'), 'A long result scrolls.');
consoleScreen(['enter'])->show('Short result.');

// Serial: ASCII and basic colours, and the minimum size is enforced.
$screen = consoleScreen(['enter'], false, 80, 24, $frames);
$screen->menu($snapshot, $available, $refresh);
$ansi = implode('', $frames);
checkConsole(preg_match('/[^\x00-\x7f]/', $ansi) !== 1 && !str_contains($ansi, '38;5'), 'Serial mode is ASCII with basic colours at 80x24.');
checkConsole(str_contains(implode("\n", consoleRows($frames)), 'Logout') && str_contains(implode("\n", consoleRows($frames)), 'em1'),
	'The 80x24 screen still shows actions and interfaces.');
foreach ([[79, 24], [80, 23]] as [$c, $r]) {
	try {
		consoleScreen([], true, $c, $r);
		throw new RuntimeException('Too small.');
	} catch (RuntimeException $e) {
		checkConsole(str_contains($e->getMessage(), '80 by 24'), 'The size limit is explained.');
	}
}
// A USB key appears in the overview and the menu as soon as it is inserted.
$usb = ['disk' => 'da1', 'device' => '/dev/da1s1', 'bytes' => 14 * 1024 ** 3, 'model' => 'K', 'filesystem' => 'msdosfs', 'label' => '', 'state' => 'ready', 'reason' => ''];
$withUsb = ['usb' => $usb] + $snapshot;
checkConsole(consoleScreen(['u'], true, 100, 30, $frames)->menu($withUsb, $available, $refresh) === 'u', 'U opens the USB key actions.');
$all = implode("\n", consoleRows($frames));
checkConsole(str_contains($all, 'USB key') && str_contains($all, 'FAT32') && str_contains($all, 'da1: export or import settings'),
	'A ready key is shown in the overview and the menu.');
checkConsole(consoleScreen(['u', 'enter'])->menu($snapshot, $available, $refresh) === '1', 'U does nothing while no key is inserted.');
$bad = ['usb' => ['state' => 'unsupported', 'filesystem' => 'ntfs', 'reason' => 'x'] + $usb] + $snapshot;
consoleScreen(['enter'], true, 100, 30, $frames)->menu($bad, $available, $refresh);
$all = implode("\n", consoleRows($frames));
checkConsole(str_contains($all, 'not usable'), 'A key in an unsupported format is shown as not usable.');
$inserted = static fn(): array => $withUsb;
checkConsole(consoleScreen(['timeout', 'u'])->menu($snapshot, $available, $inserted) === 'u', 'A key inserted while the menu is open appears after the next refresh.');
checkConsole(consoleScreen(['down', 'enter'])->choose('Pick', ['a' => 'Alpha', 'b' => 'Beta']) === 'b', 'The list chooser picks with the arrows.');
checkConsole(consoleScreen(['esc'])->choose('Pick', ['a' => 'Alpha']) === null, 'Esc cancels the list chooser.');
checkConsole(count(ConsoleDashboard::OPTIONS) === 19, 'The action list matches the menu numbers 0 to 18.');
echo "Full-screen console passed overview, actions, shortcuts, refresh, questions, results, serial and size limits.\n";
