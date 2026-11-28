<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Installer\FullScreenTerminal;
use FreeSense\Tui\Canvas;
use FreeSense\Tui\Console;
use FreeSense\Tui\Keyboard;
use FreeSense\Tui\Theme;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkScreen(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

final class Keys implements Keyboard {
	/** @param list<string> $keys */
	public function __construct(private array $keys) {}
	public function read(): string {
		if ($this->keys === []) throw new RuntimeException('The terminal closed.');
		return array_shift($this->keys);
	}
	public function pending(): bool { return false; }
	public function poll(float $seconds): ?string { return $this->keys === [] ? null : array_shift($this->keys); }
}

/** The rows of the last painted frame as plain text. Each frame starts with the cursor-hide and home sequences, then one positioned row at a time. */
function lastFrame(array $frames): array {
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

function screen(array $keys, bool $unicode = true, int $cols = 100, int $rows = 30, ?array &$frames = null): FullScreenTerminal {
	$frames = [];
	return new FullScreenTerminal(new Keys($keys), static function (string $out) use (&$frames): void { $frames[] = $out; }, $cols, $rows, new Theme($unicode, $unicode));
}

// The canvas clips, styles and paints.
$canvas = new Canvas(10, 3);
$canvas->text(8, 1, 'abcdef', '1');
$canvas->box(0, 0, 4, 3, new Theme(false, false), '33');
checkScreen($canvas->rowText(1) === '|  |    ab', 'The canvas clips text at the edge and draws a box.');
checkScreen(str_contains($canvas->toAnsi(), "\e[0;1mab"), 'Styles become escape sequences.');

// Too small a terminal is refused.
foreach ([[79, 24], [80, 23]] as [$c, $r]) {
	try {
		screen([], true, $c, $r);
		throw new RuntimeException('A terminal smaller than 80x24 must be refused.');
	} catch (RuntimeException $e) {
		checkScreen(str_contains($e->getMessage(), '80 by 24'), 'The size limit is explained.');
	}
}

// A menu: arrows move, digits jump, Enter selects, Esc goes back.
$t = screen(['down', 'down', 'up', 'enter'], true, 100, 30, $frames);
$t->begin(['Choose storage', 'File system', 'Review'], ['Firmware' => 'UEFI', 'Disks' => '2']);
$t->step(1);
$t->say('Pick the file system for the installed system.');
checkScreen($t->choose('File system', ['zfs' => 'ZFS with boot environments', 'ufs' => 'UFS, simple', 'x' => 'Other'], 'zfs') === 'ufs', 'Arrows move the highlight, Enter picks.');
$rows = lastFrame($frames);
$all = implode("\n", $rows);
checkScreen(screen(['3', 'enter'])->choose('P', ['a' => 'A', 'b' => 'B', 'c' => 'C']) === 'c', 'A digit jumps to that row.');
checkScreen(screen(['esc'])->choose('P', ['a' => 'A']) === null, 'Esc is back.');
checkScreen(screen(['up', 'enter'])->choose('P', ['a' => 'A', 'b' => 'B'], 'a') === 'b', 'Up from the first row wraps to the last.');
checkScreen(str_contains($all, '+ Choose storage') && str_contains($all, '> File system') && str_contains($all, '· Review'),
	'The side panel marks done, current and pending steps.');
checkScreen(str_contains($all, 'Firmware') && str_contains($all, 'UEFI') && str_contains($all, 'Step 2 of 3'), 'The side panel shows facts and the title bar shows the step.');
checkScreen(str_contains($all, 'Pick the file system') && str_contains($all, 'ZFS with boot environments') && str_contains($all, 'Enter select'),
	'The question, the options and the key hints are shown.');
checkScreen(str_contains(implode('', $frames), "\e[0;38;5;208m┌") && str_contains(implode('', $frames), "\e[0;30;48;5;208m"), 'The border and the highlight are orange.');
checkScreen(count($rows) === 30 && str_starts_with($rows[0], '┌') && str_ends_with($rows[0], '┐') && str_starts_with($rows[29], '└'),
	'The frame goes all the way round the screen.');

// Text fields: editing with the cursor keys, a default, hidden input and back.
checkScreen(screen(['left', 'backspace', 'z', 'end', 'q', 'enter'])->ask('Name', 'ab') === 'zbq', 'The default is editable with the cursor keys.');
checkScreen(screen(['enter'])->ask('Name', 'FreeSense') === 'FreeSense', 'Enter accepts the default.');
checkScreen(screen(['esc'])->ask('Name') === null, 'Esc is back from a text field.');
checkScreen(screen(['a', 'enter'])->ask('Name') === 'a', 'Typing without a default.');
$t = screen(['s', 'e', 'c', ' ', 'r', 'x', 'backspace', 'enter'], true, 100, 30, $frames);
checkScreen($t->askHidden('Password') === 'sec r', 'A hidden answer is returned as typed.');
$painted = implode('', array_map(static fn($f) => (string)preg_replace('/\e\[[0-9;?]*[A-Za-z]/', '', $f), $frames));
checkScreen(!str_contains($painted, 'sec') && str_contains($painted, '*****'), 'A password is never painted, only stars.');

// The progress screen.
$t = screen([], true, 100, 30, $frames);
$t->begin(['One', 'Two']);
$t->progress(3, 12, 'Create the ZFS pool');
$all = implode("\n", lastFrame($frames));
checkScreen(str_contains($all, 'Installing FreeSense') && str_contains($all, 'Create the ZFS pool') && str_contains($all, '25%')
	&& str_contains($all, 'Step 3 of 12') && str_contains($all, '+ One'), 'Progress shows the step, a bar and the percentage.');
checkScreen(str_contains($all, 'Command output is kept'), 'Progress says where the command output goes.');

// A serial line gets ASCII lines and basic colours.
$t = screen(['enter'], false, 80, 24, $frames);
$t->begin(['One', 'Two']);
$t->step(0);
$t->choose('Pick', ['a' => 'A']);
$ansi = implode('', $frames);
checkScreen(preg_match('/[^\x00-\x7f]/', $ansi) !== 1 && str_contains($ansi, ';33m') && !str_contains($ansi, '38;5'), 'Serial mode is plain ASCII with the 16 ANSI colours.');
checkScreen(str_starts_with(lastFrame($frames)[0], '+---'), 'ASCII frame corners.');

// Many options scroll, and a long answer scrolls in its field.
$many = [];
for ($i = 1; $i <= 40; $i++) $many["k$i"] = "Option $i";
$t = screen(['end', 'enter'], true, 80, 24, $frames);
checkScreen($t->choose('Many', $many) === 'k40', 'A long menu reaches its last row.');
checkScreen(str_contains(implode("\n", lastFrame($frames)), 'Option 40'), 'A long menu scrolls to show the highlighted row.');
$t = screen([...array_fill(0, 120, 'a'), 'enter'], true, 80, 24, $frames);
checkScreen(strlen((string)$t->ask('Long')) === 120, 'A long answer is accepted and scrolls in its field.');

// The real console turns raw bytes into key names.
$in = fopen('php://memory', 'w+');
fwrite($in, "ab\r\x7f\e[A\e[B\e[3~\e[15~z");
rewind($in);
$console = new Console($in, fopen('php://memory', 'w+'));
$got = [];
for ($i = 0; $i < 8; $i++) $got[] = $console->read();
checkScreen($got === ['a', 'b', 'enter', 'backspace', 'up', 'down', 'delete', 'z'], 'Keys parse, and an unknown function key is skipped: ' . implode(',', $got));
echo "Full-screen installer passed layout, orange frame, side panel, menus, fields, progress, serial mode and key parsing.\n";
