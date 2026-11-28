<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Update\ZfsPoolForm;
use FreeSense\Http\Update\ZfsStatusView;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\NoticeQueue;
use FreeSense\Notifications\NotificationContext;
use FreeSense\Notifications\NotifierFactory;
use FreeSense\System\CommandOutput;
use FreeSense\System\Zfs\StorageUsage;
use FreeSense\System\Zfs\ZfsPoolAlarm;
use FreeSense\System\Zfs\ZfsPools;
use FreeSense\System\Zfs\ZpoolStatusParser;
use FreeSense\Web\DashboardLayout;

/* The ZFS pool status owner, its notices, the scrub action and the Storage reading, against recorded zpool, df and swapinfo output. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function zpCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

// Recorded on the ZFS lab VM (FreeSense 2.0, mirror of two disks) and the documented DEGRADED form of OpenZFS.
const ONLINE_STATUS = "  pool: FreeSense\n state: ONLINE\n  scan: scrub repaired 0B in 00:00:04 with 0 errors on Fri Nov 27 17:45:46 2026\nconfig:\n\n"
	. "\tNAME        STATE     READ WRITE CKSUM\n\tFreeSense   ONLINE       0     0     0\n\t  mirror-0  ONLINE       0     0     0\n\t    da0p3   ONLINE       0     0     0\n\t    da1p2   ONLINE       0     0     0\n\nerrors: No known data errors\n";
const RUNNING_STATUS =
	"  pool: FreeSense\n state: ONLINE\n  scan: scrub in progress since Fri Nov 27 17:45:42 2026\n\t470M / 470M scanned, 27.5K / 470M issued at 27.5K/s\n\t0B repaired, 0.01% done, no estimated completion time\nconfig:\n\n"
	. "\tNAME        STATE     READ WRITE CKSUM\n\tFreeSense   ONLINE       0     0     0\n\t  mirror-0  ONLINE       0     0     0\n\t    da0p3   ONLINE       0     0     0\n\t    da1p2   ONLINE       0     0     0\n\nerrors: No known data errors\n";
const DEGRADED_STATUS =
	"  pool: FreeSense\n state: DEGRADED\nstatus: One or more devices could not be opened.  Sufficient replicas exist for\n\tthe pool to continue functioning in a degraded state.\n"
	. "action: Attach the missing device and online it using 'zpool online'.\n   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-2Q\n  scan: none requested\nconfig:\n\n"
	. "\tNAME                     STATE     READ WRITE CKSUM\n\tFreeSense                DEGRADED     0     0     0\n\t  mirror-0               DEGRADED     0     0     0\n"
	. "\t    da0p3                ONLINE       0     0     3\n\t    1234567890123456789  UNAVAIL      0     0     0  was /dev/da1p2\n\nerrors: No known data errors\n";

// 1. The parser.
$parser = new ZpoolStatusParser();
$online = $parser->parse(ONLINE_STATUS);
zpCheck($online['name'] === 'FreeSense' && $online['state'] === 'ONLINE' && $online['errors'] === 'No known data errors' && count($online['devices']) === 4
	&& array_column($online['devices'], 'depth') === [0, 1, 2, 2] && $online['devices'][2]['name'] === 'da0p3', 'An ONLINE mirror reads with its device tree.');
zpCheck($online['scrub']['kind'] === 'scrub' && $online['scrub']['state'] === 'finished' && $online['scrub']['errors'] === 0
	&& $online['scrub']['endedAt'] === strtotime('Fri Nov 27 17:45:46 2026'), 'A finished scrub has its errors and end time.');
$running = $parser->parse(RUNNING_STATUS);
zpCheck($running['scrub']['state'] === 'running' && $running['scrub']['percent'] === 0.01 && str_contains($running['scan'], 'issued at'), 'A running scrub has its progress.');
$degraded = $parser->parse(DEGRADED_STATUS);
zpCheck($degraded['state'] === 'DEGRADED' && str_starts_with($degraded['status'], 'One or more devices could not be opened.')
	&& str_contains($degraded['status'], 'degraded state.')
	&& str_contains($degraded['action'], 'zpool online') && $degraded['scrub']['state'] === 'none' && $degraded['devices'][3]['state'] === 'UNAVAIL'
	&& $degraded['devices'][3]['note'] === 'was /dev/da1p2' && $degraded['devices'][2]['checksum_errors'] === 3,
		'A DEGRADED pool reads with advice, the missing device and its errors.');
zpCheck(ZpoolStatusParser::scrub('resilvered 1.2G in 00:01:00 with 0 errors on Sat Nov 28 10:00:00 2026')['kind'] === 'resilver'
	&& ZpoolStatusParser::scrub('scrub canceled on Sat Nov 28 10:00:00 2026')['state'] === 'canceled'
		&& ZpoolStatusParser::scrub('scrub paused since Sat Nov 28 2026')['state'] === 'paused'
	&& ZpoolStatusParser::scrub(null)['state'] === 'none', 'Resilver, canceled and paused scans are recognised.');
zpCheck($parser->parse('')['devices'] === [] && $parser->parse("garbage\n\x07")['state'] === null, 'Unknown text reads as nothing.');

// 2. The pools: zpool list and status merged; scrub now and when due.
final class FakeZpool {
	public string $status = ONLINE_STATUS;
	public string $health = 'ONLINE';
	public bool $zfs = true;
	/** @var list<list<string>> */
	public array $ran = [];

	public function __invoke(array $argv, int $max = 0): CommandOutput {
		$this->ran[] = $argv;
		zpCheck($argv[0] === ZfsPools::ZPOOL, 'Only zpool runs.');
		if (!$this->zfs) {
			return new CommandOutput(1, '');
		}
		return match ($argv[1]) {
			'list' => new CommandOutput(0, "FreeSense\t6979321856\t492603904\t6486717952\t3\t{$this->health}\n"),
			'status' => new CommandOutput(0, $this->status),
			'scrub' => new CommandOutput(0, ''),
		};
	}
}
$fake = new FakeZpool();
$pools = new ZfsPools($fake(...), clock: static fn(): int => strtotime('Fri Nov 27 18:00:00 2026'));
$list = $pools->pools();
zpCheck(count($list) === 1 && $list[0]['name'] === 'FreeSense' && $list[0]['size'] === 6979321856 && $list[0]['free'] === 6486717952 && $list[0]['fragmentation'] === 3
	&& $list[0]['capacity_percent'] === 7.1 && $list[0]['health'] === 'ONLINE' && $list[0]['device_errors'] === 0
		&& $list[0]['scrub']['state'] === 'finished', 'The pool reads in the 1.2 shape plus the scrub state.');
zpCheck($fake->ran[0] === [ZfsPools::ZPOOL, 'list', '-Hp', '-o', 'name,size,alloc,free,frag,health']
	&& $fake->ran[1] === [ZfsPools::ZPOOL, 'status', '-p', 'FreeSense'], 'Fixed vectors read the pools.');
$pools->scrub('FreeSense');
zpCheck(end($fake->ran) === [ZfsPools::ZPOOL, 'scrub', 'FreeSense'], 'Scrub now starts zpool scrub.');
$refuses = static function (callable $run, string $class, string $contains = ''): void {
	try {
		$run();
	} catch (Throwable $error) {
		zpCheck($error instanceof $class && ($contains === '' || str_contains($error->getMessage(), $contains)), 'Unexpected refusal ' . $error::class . ': ' . $error->getMessage());
		return;
	}
	throw new RuntimeException("Expected $class.");
};
$refuses(fn() => $pools->scrub('nope'), FreeSense\Validation\InvalidField::class, 'does not exist');
$refuses(fn() => $pools->scrub('-x'), FreeSense\Validation\InvalidField::class);
zpCheck($pools->scrubDue() === [], 'A pool scrubbed today is not due.');
$fake->status = RUNNING_STATUS;
$refuses(fn() => $pools->scrub('FreeSense'), DomainException::class, 'already running');
zpCheck($pools->scrubDue() === [], 'A running scrub is never started twice.');
$fake->status = DEGRADED_STATUS;
$fake->health = 'DEGRADED';
$count = count($fake->ran);
zpCheck($pools->scrubDue() === ['FreeSense'] && end($fake->ran) === [ZfsPools::ZPOOL, 'scrub', 'FreeSense'], 'A never-scrubbed pool is due.');
$late = new ZfsPools($fake(...), clock: static fn(): int => strtotime('Fri Nov 27 17:45:46 2026') + 36 * 86400);
$fake->status = ONLINE_STATUS;
$fake->health = 'ONLINE';
zpCheck($late->scrubDue() === ['FreeSense'], 'A pool scrubbed more than 35 days ago is due.');
$fake->zfs = false;
zpCheck($pools->pools() === null && $pools->scrubDue() === [], 'Without ZFS there are no pools.');
$refuses(fn() => $pools->scrub('FreeSense'), DomainException::class, 'does not use ZFS');
$fake->zfs = true;

// 3. The alarm: DEGRADED and new errors once each, ONLINE again, scrub errors; first reading sets the error baseline.
$sent = [];
$dir = sys_get_temp_dir() . '/fs20-zfs-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$inbox = new NoticeInbox($dir . '/inbox', static fn(): int => 1795000000);
	$dispatcher = new Dispatcher(static fn(): NotificationContext => NotificationContext::fromDocument((static function (): DOMDocument {
		$d = new DOMDocument();
		$d->loadXML('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
		return $d;
	})()), NotifierFactory::standard(), new NoticeQueue($dir . '/queue', static fn(): int => 1795000000), $inbox, static fn(): int => 1795000000);
	$alarm = new ZfsPoolAlarm($dispatcher, $dir . '/state.json');
	$pool = $pools->pools();
	zpCheck($alarm->observe($pool) === [] && $alarm->observe($pool) === [], 'A healthy pool raises nothing.');
	$fake->status = DEGRADED_STATUS;
	$fake->health = 'DEGRADED';
	$bad = $pools->pools();
	zpCheck($alarm->observe($bad) === ['FreeSense:degraded', 'FreeSense:errors'], 'DEGRADED and the new checksum errors are announced.');
	zpCheck($alarm->observe($bad) === [], 'A state that persists is announced once.');
	$fake->status = ONLINE_STATUS;
	$fake->health = 'ONLINE';
	zpCheck($alarm->observe($pools->pools()) === ['FreeSense:online'], 'ONLINE again is announced.');
	$fake->health = 'FAULTED';
	$fresh = new ZfsPoolAlarm($dispatcher, $dir . '/state2.json');
	zpCheck($fresh->observe($pools->pools()) === ['FreeSense:faulted'], 'A pool that is already in trouble at the first reading is announced.');
	$fake->health = 'ONLINE';
	$withErrors = $pools->pools();
	$withErrors[0]['scrub'] = ['kind' => 'scrub', 'state' => 'finished', 'percent' => 100.0, 'errors' => 2, 'endedAt' => 1795000500];
	$fresh->observe($pools->pools());
	zpCheck(in_array('FreeSense:scrub', $fresh->observe($withErrors), true) && $fresh->observe($withErrors) === [], 'A scrub that found errors is announced once.');
	$listed = $inbox->list();
	$subjects = array_column($listed, 'subject');
	zpCheck(in_array('ZFS pool FreeSense is DEGRADED', $subjects, true) && in_array('ZFS pool FreeSense is FAULTED', $subjects, true), 'The notices reach the bell.');
	file_put_contents($dir . '/state3.json', '{broken');
	zpCheck((new ZfsPoolAlarm($dispatcher, $dir . '/state3.json'))->observe($pools->pools()) === [], 'A damaged state file starts over quietly.');
} finally {
	exec('rm -rf ' . escapeshellarg($dir));
}

// 4. Storage: df and swapinfo.
$df =
	"Filesystem                         Type    1024-blocks   Used   Avail Capacity  Mounted on\nFreeSense/ROOT/default             zfs         6598910 476993 6121916     7%    /\n"
	. "/dev/gpt/efiboot0                  msdosfs      262128    687  261441     0%    /boot/efi\nFreeSense/var/log zfs 6121916 100 6121816 0% /var/log\n";
zpCheck(StorageUsage::parseDf($df) === [['device' => 'FreeSense/ROOT/default', 'type' => 'zfs', 'total_bytes' => 6598910 * 1024, 'used_bytes' => 476993 * 1024, 'mount' => '/'],
	['device' => '/dev/gpt/efiboot0', 'type' => 'msdosfs', 'total_bytes' => 262128 * 1024, 'used_bytes' => 687 * 1024, 'mount' => '/boot/efi'],
	['device' => 'FreeSense/var/log', 'type' => 'zfs', 'total_bytes' => 6121916 * 1024, 'used_bytes' => 100 * 1024, 'mount' => '/var/log']], 'df rows become file systems in bytes.');
zpCheck(
	StorageUsage::parseSwapinfo("Device          1K-blocks     Used    Avail Capacity\n/dev/gpt/swap0    1048576        0  1048576     0%\n") === [
	'total_bytes' => 1073741824, 'used_bytes' => 0]
	&& StorageUsage::parseSwapinfo("Device 1K-blocks Used Avail Capacity\n/dev/a 100 10 90 10%\n/dev/b 100 20 80 20%\nTotal 200 30 170 15%\n") === [
		'total_bytes' => 204800, 'used_bytes' => 30720]
	&& StorageUsage::parseSwapinfo("Device 1K-blocks Used Avail Capacity\n") === null, 'swapinfo sums devices or takes the Total line; no swap is null.');
$usage = new StorageUsage(static fn(array $argv): CommandOutput => new CommandOutput(0, $argv[0] === StorageUsage::DF ? $df : ''));
zpCheck(count(ZfsStatusView::storage($usage)['disks']) === 3, 'The storage read combines both.');

// 5. Routes, grants, the scrub command and the dashboard catalogue.
zpCheck(ManagementRoute::resolve(ZfsStatusView::PATH) === ManagementRoute::ZfsStatus && ManagementRoute::resolve(ZfsStatusView::STORAGE_PATH) === ManagementRoute::StorageStatus
	&& ManagementRoute::ZfsStatus->permission() === ApiPermission::SystemStatus && ManagementRoute::resolve('/assets/status/storage.js') === ManagementRoute::StorageWidgetScript,
	'The reads and the widget module have routes.');
zpCheck(isset(DashboardLayout::CATALOGUE['zfs'], DashboardLayout::CATALOGUE['storage'])
	&& DashboardLayout::CATALOGUE['storage']['settings']['all']['kind'] === 'bool', 'Both widgets are in the catalogue.');
zpCheck(ManagementRouter::systemCommands()['scrubZfsPool'] === ZfsPoolForm::Scrub && ZfsPoolForm::Scrub->permission() === ApiPermission::EditBootEnvironments
	&& isset(ZfsPoolForm::Scrub->schema()['confirmation']), 'Scrub now is a registered, confirmed command under the boot environment edit grant.');
$data = ZfsStatusView::zfs($pools, new FreeSense\System\BootEnvironments\BootEnvironmentService(
	static fn(): CommandOutput => new CommandOutput(0, "default\tNR\t/\t1G\t2026-11-27 17:39\n")),
	new FreeSense\System\BootEnvironments\BootEnvironmentProperties(static fn(): CommandOutput => new CommandOutput(1, '')));
zpCheck($data['zfs_active'] === true && $data['boot_environment'] === ['supported' => true, 'count' => 1, 'current' => 'default', 'pending' => false],
	'The ZFS read names the boot environment in use.');
$fake->zfs = false;
zpCheck(ZfsStatusView::zfs($pools)['zfs_active'] === false, 'UFS reads as no ZFS.');
$fake->zfs = true;
$configDir = sys_get_temp_dir() . '/fs20-zfsform-' . bin2hex(random_bytes(6));
mkdir($configDir, 0700);
try {
	$store = new ConfigurationStore($configDir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
	$run = static function (array $body, ?Closure $authorize = null) use ($store, $pools): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], ZfsPoolForm::Scrub->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return ZfsPoolForm::Scrub->execute($store, $values, $authorize ?? static fn() => null, $pools);
	};
	zpCheck($run(['pool' => 'FreeSense']) === ['message' => 'The scrub started.'], 'The command starts the scrub.');
	foreach ([[['pool' => 'ghost'], null, 422], [['pool' => 'FreeSense'], static fn() => throw new FormError(403, 'forbidden', 'No.'), 403]] as [$body, $authorize, $status]) {
		try {
			$run($body, $authorize);
			throw new RuntimeException('Expected a refusal.');
		} catch (FormError $error) {
			zpCheck($error->status === $status, "Expected $status, got {$error->status}.");
		}
	}
	$fake->status = RUNNING_STATUS;
	try {
		$run(['pool' => 'FreeSense']);
		throw new RuntimeException('Expected a refusal.');
	} catch (FormError $error) {
		zpCheck($error->status === 409, 'A running scrub answers 409.');
	}
} finally {
	exec('rm -rf ' . escapeshellarg($configDir));
}
echo "ZFS pool checks passed.\n";
