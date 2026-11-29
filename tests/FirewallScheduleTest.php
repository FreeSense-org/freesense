<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Firewall schedules: time logic, the stored 1.2 elements, the compiled phases and the confirmed time switch. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportContext;
use FreeSense\Config\Import\ScheduleConverter;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\ScheduleEnforcer;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Schedules\LocalTime;
use FreeSense\Firewall\Schedules\RuleSchedules;
use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Schedules\TimeRange;
use FreeSense\Notifications\Notice;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function scheduleCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function scheduleRefuses(Closure $call, string $part): void {
	try {
		$call();
	} catch (InvalidArgumentException | InvalidField | DomainException $error) {
		scheduleCheck(str_contains($error->getMessage(), $part), "Refused for another reason: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Not refused: $part");
}

// ---- Time ranges, as 1.2 filter_get_time_based_rule_status ----
$at = static fn(string $local): DateTimeImmutable => new DateTimeImmutable($local, new DateTimeZone('UTC'));
// 2026-11-30 is a Monday.
$office = TimeRange::edited(['position' => '1,2,3,4,5', 'hour' => '8:00-17:00']);
foreach (['2026-11-30 07:59' => false, '2026-11-30 08:00' => true, '2026-11-30 16:59' => true, '2026-11-30 17:00' => false,
	'2026-12-05 12:00' => false] as $time => $open) {
	scheduleCheck($office->covers($at($time)) === $open, "Weekdays at $time");
}
$whole = TimeRange::edited(['position' => '1', 'hour' => '0:00-23:59']);
scheduleCheck($whole->covers($at('2026-11-30 00:00')) && $whole->covers($at('2026-11-30 23:59')) && !$whole->covers($at('2026-12-01 00:00')),
	'"23:59" is the end of the day: a full day has no gap.');
// Dates are the pairs the editor lists: 25 December and 1 January, not 1 December or 25 January.
$dates = TimeRange::edited(['month' => '12,1', 'day' => '25,1', 'hour' => '0:00-23:59']);
scheduleCheck($dates->covers($at('2026-12-25 10:00')) && $dates->covers($at('2027-01-01 10:00')) && !$dates->covers($at('2026-12-01 10:00'))
	&& !$dates->covers($at('2027-01-25 10:00')), 'Dates are paired.');
scheduleCheck($dates->crossDates() === ['12/1', '1/25'], 'The dates 1.2 matched beyond the listed ones are named.');
scheduleCheck(TimeRange::fromRecord(['position' => '7', 'hour' => '18:00-8:00'])->covers($at('2026-12-06 19:00')) === false, 'A stored reversed range never opens.');
foreach ([[['hour' => '8:00-17:00'], 'at least one day'], [['position' => '1', 'month' => '1', 'day' => '1', 'hour' => '0:00-1:00'], 'either weekdays or dates'],
	[['position' => '8', 'hour' => '0:00-1:00'], 'invalid weekday'], [['position' => '1', 'hour' => '9:00-8:00'], 'later than its stop'],
	[['position' => '1', 'hour' => '25:00-26:00'], 'invalid time'], [['month' => '2', 'day' => '30', 'hour' => '0:00-1:00'], 'does not exist'],
	[['month' => '1,2', 'day' => '1', 'hour' => '0:00-1:00'], 'one day for each month'], [['position' => '1'], 'start and a stop']] as [$record, $why]) {
	scheduleRefuses(static fn() => TimeRange::edited($record), $why);
}
scheduleRefuses(static fn() => Schedule::of('pass', '', '', [['position' => '1']]), 'characters');
scheduleRefuses(static fn() => Schedule::of('office', '', '', []), 'at least one time range');

// The zone of System > General Setup, across a daylight saving change.
$berlin = ConfigurationDocument::parse('<freesense format="2.0"><system><timezone>Europe/Berlin</timezone></system></freesense>');
$utc = static fn(string $time): int => (new DateTimeImmutable($time, new DateTimeZone('UTC')))->getTimestamp();
scheduleCheck(LocalTime::of($berlin, $utc('2026-11-30 07:00'))->format('H:i') === '08:00'
	&& LocalTime::of($berlin, $utc('2026-07-06 06:00'))->format('H:i') === '08:00', 'Local time follows the zone and daylight saving.');
scheduleCheck(LocalTime::of(ConfigurationDocument::parse('<freesense format="2.0"/>'), $utc('2026-11-30 07:00'))->format('H:i') === '07:00', 'Without a zone: UTC.');

// ---- Stored elements and the compiled, confirmed switch ----
$dir = sys_get_temp_dir() . '/freesense-schedules-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><timezone>UTC</timezone></system><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces></freesense>');
	$save = static fn(string $name, array $ranges, ?string $original = null): array => $store->editDocument(static fn(DOMDocument $doc): array
		=> Schedules::put($doc, Schedules::draft($doc)['revision'], $original, Schedule::of($name, 'Test', '', $ranges, edited: true)));
	$save('office', [['position' => '1,2,3,4,5', 'hour' => '8:00-17:00', 'rangedescr' => 'Work']]);
	$save('night', [['position' => '1,2,3,4,5,6,7', 'hour' => '20:00-23:59']]);
	$stored = $store->read();
	scheduleCheck(preg_match('~<schedules><schedule><name>night</name>.*<name>office</name><descr>Test</descr><schedlabel>[0-9a-f]{14}</schedlabel>'
		. '<timerange><position>1,2,3,4,5</position><hour>8:00-17:00</hour><rangedescr>Work</rangedescr></timerange></schedule></schedules>~s', $stored) === 1,
		"The 1.2 element names, sorted by name: $stored");

	$policy = new StoredPolicy($store);
	$rules = static fn(): array => $policy->read()['rules'];
	$policy->replace($policy->read()['revision'], [
		['enabled' => true, 'action' => 'block', 'source' => '192.0.2.66', 'destination' => 'any', 'sched' => 'night'],
		['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.50', 'destination' => 'any', 'sched' => 'office', 'description' => 'Office only'],
		['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.51', 'destination' => 'any'],
	]);
	scheduleCheck($rules()[1]['sched'] === 'office' && str_contains($store->read(), 'sched="office"'), 'The rule keeps its schedule.');
	// A client that does not send the field keeps the schedule; only an empty value removes it.
	$without = array_map(static fn(array $rule): array => array_diff_key($rule, ['sched' => true]), $rules());
	$policy->replace($policy->read()['revision'], $without);
	scheduleCheck($rules()[1]['sched'] === 'office', 'An omitted schedule was dropped.');
	scheduleRefuses(static fn() => $policy->replace($policy->read()['revision'], [['enabled' => false, 'action' => 'pass', 'source' => 'any',
		'destination' => 'any', 'sched' => 'missing']]), 'does not exist');
	scheduleRefuses(static fn() => $store->editDocument(static fn(DOMDocument $doc): array => Schedules::remove($doc, Schedules::draft($doc)['revision'], 'office')),
		'Currently in use by Office only');
	scheduleRefuses(static fn() => $save('work', [['position' => '1', 'hour' => '0:00-1:00']], 'office'), 'may not be modified');
	scheduleRefuses(static fn() => $save('night', [['position' => '1', 'hour' => '0:00-1:00']]), 'already exists');

	$time = $utc('2026-11-30 12:00');
	$compile = static fn(string $when): SavedCandidate => SavedCandidate::fromDocument($store->document(), now: $utc($when));
	$label = RuleSchedules::label('office');
	$noon = $compile('2026-11-30 12:00');
	$evening = $compile('2026-11-30 21:00');
	scheduleCheck(str_contains($noon->text, "from 192.0.2.50 to any tag FS_LAN_PASS keep state (floating) label \"$label\" label \"descr=Office only\"")
		&& !str_contains($noon->text, '192.0.2.66') && !str_contains($evening->text, '192.0.2.50') && str_contains($evening->text, '192.0.2.66')
		&& str_contains($evening->text, 'from 192.0.2.51'), "Pass and block rules are loaded only inside their window:\n{$noon->text}\n{$evening->text}");
	// The native readback expects PF to print every line but the comments and global options: the schedule note is one of them.
	foreach ([$noon, $evening] as $candidate) {
		scheduleCheck(FsFilterRuntime::canonicalLineCount($candidate) === count(preg_grep('/\A(?!#|set )./', explode("\n", $candidate->text))),
			'The canonical line count of a scheduled policy.');
	}
	$restored = SavedCandidate::fromInput($evening->ruleRevision, $evening->natRevision, $evening->input());
	scheduleCheck($restored->text === $evening->text && $restored->matchesSavedPolicy($store->document()), 'The journal input reproduces the phase.');

	$kernel = new TestPacketFilter();
	$loaded = [];
	$fallback = new FallbackFirewall($dir, static function (string $text) use ($kernel, &$loaded): void {
		$loaded[] = $text;
		$kernel->native = $kernel->nativeForText($text);
	}, static function () use ($kernel): array { return $kernel->native; });
	$engine = static function () use ($store, $dir, $kernel, $fallback, &$time): PolicyActivation {
		return new PolicyActivation($store, new ActivationJournal($dir), $kernel, fallback: $fallback, now: static function () use (&$time): int { return $time; });
	};
	$notices = [];
	$enforcer = static function () use ($store, $engine, $fallback, &$notices): ScheduleEnforcer {
		return new ScheduleEnforcer($store, $engine(), $fallback, static function (Notice $notice) use (&$notices): void { $notices[] = $notice->subject; });
	};
	$journal = static fn(): array => (new ActivationJournal($dir))->read();
	$text = static fn(): string => $journal()['current']['candidate']->text;

	scheduleCheck($enforcer()->run()['state'] === 'idle', 'Nothing confirmed, nothing to switch.');
	$engine()->apply($engine()->status()['configured_sha256']);
	scheduleCheck(str_contains($text(), '192.0.2.50') && !str_contains($text(), '192.0.2.66'), 'Applied in the phase of now.');
	scheduleCheck($enforcer()->run()['state'] === 'current' && $kernel->loads === 1, 'Nothing switches inside the window.');
	$first = $journal()['previous'];

	// An unapplied draft: one more rule and a longer office window. Neither may reach the running rules by a time switch.
	$policy->replace($policy->read()['revision'], [...$rules(), ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.99', 'destination' => 'any']]);
	$save('office', [['position' => '1,2,3,4,5', 'hour' => '8:00-23:59']], 'office');

	$time = $utc('2026-11-30 17:00');
	$kernel->endedSchedules = [];
	scheduleCheck($enforcer()->run()['state'] === 'current', 'The switch at the end of the window.');
	scheduleCheck(!str_contains($text(), '192.0.2.50') && !str_contains($text(), '192.0.2.99') && str_contains($text(), '192.0.2.51'),
		"The pass rule closes and the draft stays a draft:\n" . $text());
	scheduleCheck(array_values(array_unique($kernel->endedSchedules)) === [$label], 'The states of the closed pass rule are ended.');
	$status = $engine()->status();
	scheduleCheck($status['active_sha256'] !== null && $status['active_sha256'] !== $status['configured_sha256']
		&& $journal()['previous'] === $first, 'The switch is confirmed without an operator step and keeps the rollback target.');
	$engine()->recover();
	$time = $utc('2026-11-30 21:00');
	$enforcer()->run();
	scheduleCheck(str_contains($text(), '192.0.2.66'), 'The block rule is loaded when its window opens.');

	// Boot: PF is cold and the confirmed phase is from another time.
	$time = $utc('2026-12-01 09:00');
	$kernel->reset();
	$guard = new BootGuard($store, $engine(), $fallback, static function (): void {});
	scheduleCheck($guard->ensure()['state'] === 'restored' && str_contains($text(), '192.0.2.50') && !str_contains($text(), '192.0.2.66')
		&& !str_contains($text(), '192.0.2.99'), "Boot restores the confirmed rules in the phase of now:\n" . $text());

	// A changed time zone moves the windows at the next run.
	$zone = static function (string $name) use ($store): void {
		$store->save((string)preg_replace('~<timezone>[^<]*</timezone>~', "<timezone>$name</timezone>", $store->read()));
	};
	$zone('Pacific/Auckland');
	$enforcer()->run();
	scheduleCheck(!str_contains($text(), '192.0.2.50') && str_contains($text(), '192.0.2.66'), '09:00 UTC is 22:00 in Auckland.');
	$zone('UTC');
	$enforcer()->run();

	// "Do not kill connections when schedule expires".
	$store->save(str_replace('<system>', '<system><schedule_states/>', $store->read()));
	$kernel->endedSchedules = [];
	$time = $utc('2026-12-01 17:00');
	$enforcer()->run();
	scheduleCheck(!str_contains($text(), '192.0.2.50') && $kernel->endedSchedules === [], 'The states are kept when asked.');
	$store->save(str_replace('<schedule_states/>', '', $store->read()));
	$kernel->fault = 'schedule-states';
	scheduleCheck($enforcer()->run()['state'] === 'current', 'A failed state removal does not fail the run.');
	$kernel->fault = '';
	$enforcer()->run();
	scheduleCheck($kernel->endedSchedules === [$label], 'The next run ends them.');

	// An interrupted switch is finished or decided again.
	$time = $utc('2026-12-02 09:00');
	$enforcer()->run();
	$time = $utc('2026-12-02 17:00');
	$kernel->fault = 'after';
	try {
		$engine()->reconcileSchedules();
	} catch (Error) {
	}
	$kernel->fault = '';
	scheduleCheck($journal()['pending']['operation'] === 'schedule' && $enforcer()->run()['state'] === 'current' && $journal()['pending'] === null
		&& !str_contains($text(), '192.0.2.50'), 'The interrupted switch was finished.');

	// Fail closed: the pass rule's window ends and the switch is refused. It must not stay loaded.
	$time = $utc('2026-12-03 09:00');
	$enforcer()->run();
	$time = $utc('2026-12-03 17:00');
	$kernel->fault = 'refuse';
	$notices = [];
	$result = $enforcer()->run();
	scheduleCheck($result['state'] === 'fallback' && $fallback->matches($kernel->native) && str_starts_with((string)end($loaded), "block drop log all\n")
		&& $notices === ['Firewall fail-closed fallback active'], 'Fail closed: ' . json_encode($result));
	scheduleCheck($enforcer()->run()['state'] === 'fallback' && $fallback->matches($kernel->native), 'It stays closed while the rules are refused.');
	$kernel->fault = '';
	$notices = [];
	scheduleCheck($enforcer()->run()['state'] === 'restored' && !$fallback->recorded() && !str_contains($text(), '192.0.2.50')
		&& str_contains($text(), '192.0.2.51') && $notices === ['Firewall rules restored'], 'The confirmed rules return in the current phase.');

	// A refused switch that would only open a window leaves the stricter rules running.
	$time = $utc('2026-12-04 07:00');
	$enforcer()->run();
	$time = $utc('2026-12-04 09:00');
	$kernel->fault = 'refuse';
	$before = $kernel->native;
	scheduleCheck($enforcer()->run()['state'] === 'deferred' && $kernel->native === $before && !$fallback->recorded(), 'Nothing to fail closed for.');
	$kernel->fault = '';
	$enforcer()->run();
	scheduleCheck(str_contains($text(), '192.0.2.50'), 'The next run opens it.');

	// Rolling back loads the earlier approval in today's phase.
	$engine()->apply($engine()->status()['configured_sha256']);
	scheduleCheck(str_contains($text(), '192.0.2.99'), 'The operator applied the draft.');
	$time = $utc('2026-12-05 12:00');
	$enforcer()->run();
	$engine()->rollback($journal()['current']['sha256']);
	scheduleCheck(!str_contains($text(), '192.0.2.99') && !str_contains($text(), '192.0.2.50'), 'Saturday: the rolled back rules keep the window closed.');

	// An edited time range is a change to apply, even when nothing switches now.
	$engine()->apply($engine()->status()['configured_sha256']);
	$save('office', [['position' => '1', 'hour' => '8:00-9:00']], 'office');
	$status = $engine()->status();
	scheduleCheck($status['configured_sha256'] !== $status['active_sha256'], 'An edited schedule waits for Apply Changes.');
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) as $file) {
		if (is_file($file)) unlink($file);
		elseif (!in_array(basename($file), ['.', '..'], true)) {
			array_map(unlink(...), glob($file . '/*'));
			rmdir($file);
		}
	}
	rmdir($dir);
}

// ---- 1.2 import of the schedules section ----
$source = new DOMDocument();
$source->loadXML('<freesense><schedules><schedule><name>holidays</name><descr>Closed</descr><schedlabel>64f0aa11bb22c</schedlabel>'
	. '<timerange><month>12,1</month><day>25,1</day><hour>0:00-24:00</hour><rangedescr>Days off</rangedescr></timerange></schedule>'
	. '<schedule><name>broken</name><timerange><position>9</position><hour>0:00-1:00</hour></timerange></schedule></schedules></freesense>');
$context = new ImportContext($source, ConfigurationDocument::parse('<freesense format="2.0"/>'));
(new ScheduleConverter())->convert($context);
$imported = Schedules::entries($context->target);
scheduleCheck(array_keys($imported) === ['holidays'] && $context->schedules === ['holidays' => true] && $imported['holidays']->label === '64f0aa11bb22c'
	&& $imported['holidays']->ranges[0]->record() === ['month' => '12,1', 'day' => '25,1', 'hour' => '0:00-24:00', 'rangedescr' => 'Days off'],
	'A schedule keeps its 1.2 fields and label.');
scheduleCheck(count($context->unsupportedItems()) === 1 && str_contains($context->unsupportedItems()[0], 'Schedule "broken" is not imported')
	&& count($context->warnings()) === 1 && str_contains($context->warnings()[0], '12/1, 1/25'), 'A broken schedule and the extra dates are reported.');

echo "Firewall schedules passed: time logic, compiled phases, confirmed switches, boot, fail closed and import.\n";
