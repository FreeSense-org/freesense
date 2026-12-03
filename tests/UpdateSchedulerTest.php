<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Update\UpdateBehaviour;
use FreeSense\System\Update\UpdateInterval;
use FreeSense\System\Update\UpdatePolicy;
use FreeSense\System\Update\UpdateRunner;
use FreeSense\System\Update\UpdateScheduler;
use FreeSense\System\Update\UpdateStatus;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function schedCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** A release updater that records its calls and answers from a script. */
/** Raised like `UpdateRefused`, which is a DomainException. */
final class UpdateRefusedFake extends DomainException {}

final class SchedRunner implements UpdateRunner {
	public array $calls = [];
	public function __construct(public UpdateStatus $status, public ?Throwable $checkFails = null, public ?Throwable $applyFails = null, public ?UpdateStatus $afterApply = null, public ?Closure $onApply = null) {}
	public function status(): UpdateStatus { return $this->status; }
	public function check(): UpdateStatus { $this->calls[] = 'check'; return $this->checkFails === null ? $this->status : throw $this->checkFails; }
	public function apply(): UpdateStatus { $this->calls[] = 'apply'; if ($this->onApply !== null) { ($this->onApply)(); } return $this->applyFails === null ? ($this->afterApply ?? $this->status) : throw $this->applyFails; }
}

/** One scheduler with an injected clock, memory of the last attempt, busy flag, restart and log. */
function sched(SchedRunner $runner, string $now, ?int $attempt = null, bool $busy = false): array {
	$rig = (object)['attempt' => $attempt, 'restarts' => 0, 'log' => [], 'clock' => new DateTimeImmutable($now, new DateTimeZone('Europe/Copenhagen')), 'busy' => $busy];
	$rig->scheduler = new UpdateScheduler($runner, static fn(): DateTimeImmutable => $rig->clock, static fn(): bool => $rig->busy,
		static function () use ($rig): void { $rig->restarts++; }, static function (string $line) use ($rig): void { $rig->log[] = $line; },
		static fn(): ?int => $rig->attempt, static function (int $time) use ($rig): void { $rig->attempt = $time; });
	return [$rig->scheduler, $rig];
}

$offer = new UpdateStatus(checkedAt: 1, offered: '2.0.0-dev.2');
$security = new UpdateStatus(checkedAt: 1, offered: '2.0.0-dev.2', security: true);
$none = new UpdateStatus(checkedAt: 1);
$staged = new UpdateStatus(checkedAt: 1, rebootPending: true);
// 2026-12-06 is a Sunday. Weekly Sunday 03:00 is the default policy; window 02:00 to 05:00.
$weekly = new UpdatePolicy(UpdateInterval::Weekly, 0, '03:00');
$sundayNoon = '2026-12-06 12:00';

// Off: nothing runs, whatever the other values say.
[$s, $rig] = sched($r = new SchedRunner($offer), '2026-12-06 03:30');
schedCheck($s->run(new UpdatePolicy(UpdateInterval::Off, behaviour: UpdateBehaviour::Install)) === UpdateScheduler::OFF && $r->calls === [], 'Off runs nothing.');

// Not due: the last attempt is after the latest slot.
[$s, $rig] = sched($r = new SchedRunner($none), $sundayNoon, (new DateTimeImmutable('2026-12-06 03:00', new DateTimeZone('Europe/Copenhagen')))->getTimestamp() + 5);
schedCheck($s->run($weekly) === UpdateScheduler::NOTHING && $r->calls === [] && $rig->restarts === 0, 'A check already made for this slot is not repeated.');

// Due: no attempt yet, or an older one. The attempt is recorded before the check.
[$s, $rig] = sched($r = new SchedRunner($none), $sundayNoon, null);
schedCheck($s->run($weekly) === UpdateScheduler::CHECKED && $r->calls === ['check'] && $rig->attempt === $rig->clock->getTimestamp(), 'A due check runs once and is recorded.');
schedCheck($s->run($weekly) === UpdateScheduler::NOTHING && $r->calls === ['check'], 'The next run in the same slot does nothing.');
[$s, $rig] = sched($r = new SchedRunner($none), $sundayNoon, (new DateTimeImmutable('2026-11-29 03:00', new DateTimeZone('Europe/Copenhagen')))->getTimestamp());
schedCheck($s->run($weekly) === UpdateScheduler::CHECKED, 'A device that was off for a week checks at the next run.');

// A failing check is logged, recorded and not retried before the next slot.
[$s, $rig] = sched($r = new SchedRunner($none, new RuntimeException('No network.')), $sundayNoon, null);
schedCheck($s->run($weekly) === UpdateScheduler::CHECK_FAILED && $rig->attempt !== null && str_contains(implode("\n", $rig->log), 'No network.'), 'A failed check is logged.');
schedCheck($s->run($weekly) === UpdateScheduler::NOTHING && $r->calls === ['check'], 'A failed check is not retried at once.');
[$s, $rig] = sched($r = new SchedRunner($none, new UpdateRefusedFake('The channel signature is invalid.')), $sundayNoon, null);
schedCheck($s->run($weekly) === UpdateScheduler::CHECK_FAILED, 'A refused check (DomainException) is a failed check.');

// Busy: the check waits.
[$s, $rig] = sched($r = new SchedRunner($none), $sundayNoon, null, true);
schedCheck($s->run($weekly) === UpdateScheduler::BUSY && $r->calls === [] && $rig->attempt === null, 'A running package operation postpones the check.');

// Notify and download never install, even inside the window.
foreach ([UpdateBehaviour::Notify, UpdateBehaviour::Download] as $behaviour) {
	[$s, $rig] = sched($r = new SchedRunner($offer), '2026-12-06 03:10', null);
	schedCheck($s->run(new UpdatePolicy(UpdateInterval::Weekly, 0, '03:00', $behaviour)) === UpdateScheduler::CHECKED && $r->calls === ['check'] && $rig->restarts === 0,
		"Behaviour {$behaviour->value} only checks.");
}

// Install: outside the window it waits, inside it installs and restarts.
$install = new UpdatePolicy(UpdateInterval::Weekly, 0, '12:00', UpdateBehaviour::Install, windowStart: '02:00', windowEnd: '05:00');
[$s, $rig] = sched($r = new SchedRunner($offer), '2026-12-06 12:05', null);
schedCheck($s->run($install) === UpdateScheduler::WAITING && $r->calls === ['check'] && $rig->restarts === 0, 'Outside the window an offered release waits.');
$rig->clock = new DateTimeImmutable('2026-12-07 02:30', new DateTimeZone('Europe/Copenhagen'));
schedCheck($s->run($install) === UpdateScheduler::INSTALLED && $r->calls === ['check', 'apply'] && $rig->restarts === 0, 'Inside the window a later run installs the waiting release; without a staged restart it does not restart.');
[$s, $rig] = sched($r = new SchedRunner($offer, afterApply: $staged), '2026-12-07 02:30', 4102444800);
schedCheck($s->run($install) === UpdateScheduler::RESTARTED && $r->calls === ['apply'] && $rig->restarts === 1, 'An installed release that waits for a restart restarts inside the window.');
// The window closes while the installation runs: the release is installed but nothing restarts.
$r = new SchedRunner($offer, afterApply: $staged);
[$s, $rig] = sched($r, '2026-12-07 04:59', 4102444800);
$r->onApply = static function () use ($rig): void { $rig->clock = new DateTimeImmutable('2026-12-07 05:01', new DateTimeZone('Europe/Copenhagen')); };
schedCheck($s->run($install) === UpdateScheduler::INSTALLED && $rig->restarts === 0 && str_contains(implode("\n", $rig->log), 'waits for an administrator'),
	'A restart never happens after the window closed.');
// A busy system installs nothing and restarts nothing.
[$s, $rig] = sched($r = new SchedRunner($offer, afterApply: $staged), '2026-12-07 02:30', 4102444800, true);
schedCheck($s->run($install) === UpdateScheduler::BUSY && $r->calls === [], 'A busy system does not install.');
// A failed installation is logged and not restarted.
[$s, $rig] = sched($r = new SchedRunner($offer, applyFails: new DomainException('Automatic update needs ZFS.')), '2026-12-07 02:30', 4102444800);
schedCheck($s->run($install) === UpdateScheduler::INSTALL_FAILED && $rig->restarts === 0 && str_contains(implode("\n", $rig->log), 'needs ZFS'), 'A refused installation is logged.');
// A staged restart that the scheduler did not create is never restarted by a later run.
[$s, $rig] = sched($r = new SchedRunner($staged), '2026-12-07 02:30', 4102444800);
schedCheck($s->run($install) === UpdateScheduler::NOTHING && $rig->restarts === 0 && $r->calls === [], 'A pending restart of another origin is left to the administrator.');
// A release the check refuses (status not installable) is not installed.
[$s, $rig] = sched($r = new SchedRunner(new UpdateStatus(checkedAt: 1, refusal: 'The channel signature is invalid.')), '2026-12-07 02:30', 4102444800);
schedCheck($s->run($install) === UpdateScheduler::NOTHING && $r->calls === [], 'A refused release is not installed.');
[$s, $rig] = sched($r = new SchedRunner(new UpdateStatus(checkedAt: 1, offered: '2.0.0-dev.2', installBlocker: 'Automatic update needs ZFS.')), '2026-12-07 02:30', 4102444800);
schedCheck($s->run($install) === UpdateScheduler::NOTHING && $r->calls === [], 'A release that cannot be installed (UFS) stays a notice.');

// Security updates: only the switch plus a security release, and only inside the window.
$secure = new UpdatePolicy(UpdateInterval::Weekly, 0, '12:00', UpdateBehaviour::Notify, true, windowStart: '02:00', windowEnd: '05:00');
[$s, $rig] = sched($r = new SchedRunner($security), '2026-12-07 03:00', 4102444800);
schedCheck($s->run($secure) === UpdateScheduler::INSTALLED && $r->calls === ['apply'], 'A security release installs inside the window with the switch on.');
[$s, $rig] = sched($r = new SchedRunner($offer), '2026-12-07 03:00', 4102444800);
schedCheck($s->run($secure) === UpdateScheduler::NOTHING && $r->calls === [], 'An ordinary release is not installed by the security switch.');
[$s, $rig] = sched($r = new SchedRunner($security), '2026-12-07 06:00', 4102444800);
schedCheck($s->run($secure) === UpdateScheduler::WAITING && $r->calls === [], 'A security release waits for the window.');
[$s, $rig] = sched($r = new SchedRunner($security), '2026-12-07 03:00', 4102444800);
schedCheck($s->run(new UpdatePolicy(UpdateInterval::Weekly, 0, '12:00', UpdateBehaviour::Notify, false)) === UpdateScheduler::NOTHING && $r->calls === [], 'Without the switch a security release is only a notice.');

// A window that runs over midnight.
$over = new UpdatePolicy(UpdateInterval::Weekly, 0, '12:00', UpdateBehaviour::Install, windowStart: '23:00', windowEnd: '01:00');
[$s, $rig] = sched($r = new SchedRunner($offer), '2026-12-07 00:30', 4102444800);
schedCheck($s->run($over) === UpdateScheduler::INSTALLED, 'A window over midnight is open after midnight.');

echo "Update scheduler checks passed.\n";
