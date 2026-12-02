<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Tui\Canvas;
use FreeSense\Tui\Console;
use FreeSense\Tui\Frame;
use FreeSense\Tui\TextWidth;
use FreeSense\Tui\Theme;

/* Terminal layout measures display columns, not bytes: German and Danish letters, marks, wide characters, UTF-8 keys. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function widthCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$german = 'Größenänderung über Fußnoten';
$danish = 'Blåbærgrød på øen';
widthCheck(strlen($german) > TextWidth::width($german) && TextWidth::width($german) === 28, 'Accented Latin letters take one column each (German).');
widthCheck(TextWidth::width($danish) === 17 && strlen($danish) > 17, 'Accented Latin letters take one column each (Danish).');
widthCheck(TextWidth::width('ÄÖÜ ß æøå ÆØÅ') === 13, 'Capitals and ligatures too.');
widthCheck(TextWidth::width("e\u{0301}") === 1 && TextWidth::width("a\u{200B}b") === 2, 'A combining mark and a zero-width space take no column.');
widthCheck(TextWidth::width('日本語') === 6 && TextWidth::width('a日') === 3, 'East Asian wide characters take two columns.');
widthCheck(TextWidth::width('') === 0 && TextWidth::width('plain ASCII') === 11, 'ASCII is its length.');
widthCheck(TextWidth::width("bad\xff byte") === 9, 'Invalid UTF-8 counts as replaced text instead of failing.');

// Clipping never cuts inside a character and the marker fits inside the width.
foreach (['Größenänderung' => 6, 'Blåbærgrød' => 5, 'Übergrößenträger' => 9] as $text => $columns) {
	$cut = TextWidth::clip($text, $columns);
	widthCheck(preg_match('//u', $cut) === 1 && TextWidth::width($cut) <= $columns && str_starts_with($text, $cut), "Clip stays valid UTF-8 and within $columns columns: $cut");
	$marked = TextWidth::clip($text, $columns, '~');
	widthCheck(preg_match('//u', $marked) === 1 && TextWidth::width($marked) === $columns && str_ends_with($marked, '~'), "Marker fits: $marked");
}
widthCheck(TextWidth::clip('Größe', 10) === 'Größe' && TextWidth::clip('abc', 0) === '', 'Text that fits is not cut; no room gives nothing.');
widthCheck(TextWidth::clip('a日本', 2) === 'a', 'A wide character that does not fit is left out whole.');
widthCheck(TextWidth::pad('Größe', 8) === 'Größe   ' && TextWidth::pad('Größenänderung', 4) === 'Größenänderung', 'Padding counts columns.');

// Wrapping: breaks at spaces, never inside a character, long words are cut by columns.
$lines = TextWidth::wrap('Geben Sie REBOOT ein, um das Gerät jetzt neu zu starten. Größenänderungsvorgänge', 20);
foreach ($lines as $line) {
	widthCheck(TextWidth::width($line) <= 20 && preg_match('//u', $line) === 1, "Wrapped line fits: $line");
}
widthCheck(str_replace(' ', '', implode('', $lines)) === str_replace(' ', '', 'Geben Sie REBOOT ein, um das Gerät jetzt neu zu starten. Größenänderungsvorgänge'), 'Nothing is lost or cut inside a character.');
widthCheck(TextWidth::wrap("Zeile eins\nZeile zwei", 40) === ['Zeile eins', 'Zeile zwei'], 'Line feeds start a new line.');
widthCheck(TextWidth::wrap('Blåbærgrød', 4) === ['Blåb', 'ærgr', 'ød'], 'A long Danish word is cut by columns, not bytes: ' . json_encode(TextWidth::wrap('Blåbærgrød', 4), JSON_UNESCAPED_UNICODE));
widthCheck(TextWidth::wrap('', 10) === [''], 'An empty text is one empty line.');
$wrapped = TextWidth::wrap(str_repeat('Überprüfung der Schnittstellenzuweisung ', 6), 37);
widthCheck(max(array_map(TextWidth::width(...), $wrapped)) <= 37, 'Long German text wraps within the column.');

// Canvas: one cell per column, wide characters take two, marks join the cell before.
$canvas = new Canvas(30, 3);
widthCheck($canvas->text(0, 0, 'Größenänderung', '') === 14 && $canvas->rowText(0) === 'Größenänderung', 'Canvas writes German by columns.');
widthCheck($canvas->text(0, 1, 'Blåbærgrød på øen', '', 8) === 8 && $canvas->rowText(1) === 'Blåbærgr', 'Canvas stops at the limit without cutting a character.');
widthCheck($canvas->text(2, 2, 'a日b', '') === 4 && $canvas->rowText(2) === '  a日b', 'A wide character uses two cells.');
$marks = new Canvas(10, 1);
$marks->text(0, 0, "e\u{0301}x", '');
widthCheck($marks->rowText(0) === "e\u{0301}x", 'A combining mark stays with its letter.');
$bytes = new Canvas(8, 1);
$bytes->text(0, 0, "bad\xff!", '');
widthCheck(preg_match('//u', $bytes->toText()) === 1, 'The canvas never holds invalid UTF-8.');

// Frame: a long hint and a right-hand text are measured in columns.
$theme = new Theme(false, false);
$frame = new Canvas(40, 12);
Frame::draw($frame, $theme, 14, 'Übersicht', 'Größe', 'Auf/Ab bewegen   Eingabe wählen   Esc abbrechen   Größenänderung');
$hintRow = $frame->rowText(10);
widthCheck(TextWidth::width($hintRow) <= 40 && str_contains($hintRow, '~ |') && preg_match('//u', $hintRow) === 1, 'The hint is clipped by columns and ends in the marker: ' . $hintRow);
widthCheck(str_ends_with($frame->rowText(1), 'Größe |'), 'The right-hand text ends two columns before the frame: ' . $frame->rowText(1));

// Keys: a typed ä or æ is one key; the arrows still work; a stray byte is dropped.
$in = fopen('php://memory', 'w+');
fwrite($in, "ä\e[Aæ\xffø\xe2\x82\xac\e[B\x80");
rewind($in);
$out = fopen('php://memory', 'w+');
$console = new Console($in, $out);
$keys = [];
while (count($keys) < 6) {
	$key = $console->poll(0.1);
	if ($key === null) {
		break;
	}
	$keys[] = $key;
}
widthCheck($keys === ['ä', 'up', 'æ', 'ø', '€', 'down'], 'UTF-8 keys arrive whole: ' . json_encode($keys, JSON_UNESCAPED_UNICODE));
echo "TextWidth: columns, clipping, wrapping, canvas, frame and UTF-8 keys.\n";
