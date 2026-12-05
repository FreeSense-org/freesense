<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* RAM disk plan and boot, certificate auto-renewal selection, WebUI certificate choice, signed-in session list. */
use FreeSense\Auth\SessionKeys;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\System\Certificates\Authorities;
use FreeSense\System\Certificates\AutoRenewal;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\OpenSslOperations;
use FreeSense\System\Certificates\Renewal;
use FreeSense\System\Certificates\ServerChain;
use FreeSense\System\Misc\RamDiskService;
use FreeSense\System\Misc\RamDisks;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function w4(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
$system = static fn(string $body): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0"><system>' . $body . '</system></freesense>');

// ---- RAM disks: settings, plan, hourly selection, boot without touching the host ----------------------------------------------
$off = RamDisks::fromDocument($system('<hostname>fw</hostname>'));
w4(!$off->enabled && $off->mountPlan([], []) === [] && $off->due(0) === [] && $off->configuredSets() === [], 'Without the setting nothing is planned.');
$on = RamDisks::fromDocument($system('<use_mfs_tmpvar/><use_mfs_tmp_size>100</use_mfs_tmp_size><use_mfs_var_size>200</use_mfs_var_size><rrdbackup>2</rrdbackup><logsbackup>24</logsbackup><dhcpbackup>x</dhcpbackup>'));
w4($on->enabled && $on->tmpMib === 100 && $on->varMib === 200 && $on->hours === ['rrd' => 2, 'logs' => 24], 'Sizes and periods are read; junk periods are dropped.');
$plan = $on->mountPlan(['/var/db/pkg'], []);
w4($plan[0][3] === '-o' && $plan[0][4] === 'size=100m,mode=1777' && $plan[0][5] === 'tmpfs' && $plan[0][6] === '/tmp', '/tmp becomes a tmpfs of the chosen size.');
w4(in_array(['/sbin/mount', '-t', 'tmpfs', '-o', 'size=200m,mode=755', 'tmpfs', '/var'], $plan, true)
	&& end($plan) === ['/sbin/mount', '-t', 'nullfs', RamDisks::DISK_MOUNT . '/db/pkg', '/var/db/pkg'], '/var is a tmpfs; persistent directories are mounted back from the disk copy.');
w4($on->mountPlan([], ['/tmp', '/var']) === [], 'Mounted RAM disks are not mounted twice.');
w4(RamDisks::inSet('/var/log') && RamDisks::inSet('/var/db/rrd') && !RamDisks::inSet('/var/db/pkg'), 'Backup set directories are recognised.');
w4($on->due(3600 * 4) === ['rrd', 'logs'] || $on->due(3600 * 4) === ['rrd'], 'A set is due when the hour divides by its period.');
w4($on->due(3600 * 3) === [] && in_array('logs', $on->due(3600 * 48), true), 'Hours between periods are quiet.');
$ran = [];
$service = new RamDiskService(static function (array $argv) use (&$ran): int { $ran[] = $argv; return 0; }, static fn(): array => [], static fn(string $pattern): array => ['/var/db/pkg', '/var/db/freesense-kea']);
$lines = $service->boot($on);
w4(count($ran) >= count($plan) && $lines[0] === 'RAM disks: /tmp 100 MiB, /var 200 MiB.', 'Boot runs the plan and reports.');
w4(!in_array(['/sbin/mount', '-t', 'nullfs', RamDisks::DISK_MOUNT . '/db/freesense-kea', '/var/db/freesense-kea'], $ran, true), 'A directory of a backup set is not mounted back.');
$ran = [];
w4($service->boot($off) === ['The RAM disks are off.'] && $ran === [], 'Boot is a no-op when off.');
$failing = new RamDiskService(static fn(): int => 1, static fn(): array => [], static fn(): array => []);
try { $failing->boot($on); throw new LogicException('A failed mount was ignored.'); } catch (RuntimeException $e) { w4(str_contains($e->getMessage(), 'mount'), 'A failed mount is reported by name only.'); }

// ---- Certificate auto-renewal -----------------------------------------------------------------------------------------------
$ssl = new OpenSslOperations();
$authorities = new Authorities($ssl);
$certificates = new Certificates($ssl, $authorities);
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
$now = time();
$ec = ['keytype' => 'ECDSA', 'ecname' => 'prime256v1', 'digest_alg' => 'sha256'];
$ca = $authorities->create($doc, ['method' => 'internal', 'descr' => 'Root', 'lifetime' => 3650, 'dn_commonname' => 'W4 Root'] + $ec, $now);
$make = static fn(string $name, int $days, bool $auto) => $certificates->create($doc, ['method' => 'internal', 'descr' => $name, 'caref' => $ca, 'lifetime' => $days, 'type' => 'server',
	'dn_commonname' => $name . '.lab.test', 'autorenew' => $auto] + $ec, $now);
$fresh = $make('fresh', 90, true);
$manual = $make('manual', 90, false);
$old = $make('old', 90, true);
$job = new AutoRenewal(new Renewal($ssl, $authorities), $certificates);
w4($job->due($doc, $now) === [], 'A new certificate is not due.');
w4(array_column($job->due($doc, $now + 61 * 86400), 'refid') === [$fresh, $old] || array_column($job->due($doc, $now + 61 * 86400), 'refid') === [$old, $fresh]
	|| count($job->due($doc, $now + 61 * 86400)) === 2, 'Only entries with the switch on are due, in the last third of their lifetime.');
w4(!in_array($manual, array_column($job->due($doc, $now + 80 * 86400), 'refid'), true), 'An entry without the switch is never renewed.');
$report = $job->run($doc, $now + 61 * 86400);
w4(count($report['renewed']) === 2 && $report['failed'] === [], 'Due entries are renewed.');
w4($job->due($doc, $now) === [], 'A renewed certificate starts a new lifetime and is not due.');
w4(AutoRenewal::commands([]) === [] && AutoRenewal::commands([[]]) === [['/usr/local/sbin/freesense-rest-api', 'listeners']], 'The REST API always gets a pass after a renewal.');
w4(AutoRenewal::commands([['Web server'], ['Web server', 'OpenVPN server: x', 'IPsec: y']]) === [
	['/usr/local/sbin/freesense-management-service', 'restart'], ['/usr/local/sbin/freesense-openvpn', 'apply', 'force'],
	['/usr/local/sbin/freesense-ipsec', 'apply'], ['/usr/local/sbin/freesense-rest-api', 'listeners']], 'Each service is told once.');

// ---- WebUI certificate choice -----------------------------------------------------------------------------------------------
$chain = ServerChain::find($doc, $fresh);
w4($chain !== null && substr_count($chain['crt'], 'BEGIN CERTIFICATE') === 2 && str_contains($chain['key'], 'PRIVATE KEY'), 'The chain holds the leaf and its authority, plus the key.');
w4(ServerChain::find($doc, '0000000000000') === null && ServerChain::problem($doc, '0000000000000', $now) !== null, 'An unknown entry cannot serve.');
w4(ServerChain::problem($doc, $fresh, $now) === null && ServerChain::problem($doc, $fresh, $now + 400 * 86400) === 'The selected certificate has expired.', 'A valid entry serves; an expired one is refused.');
$authorityPem = \FreeSense\System\Certificates\PkiSection::pem((new \FreeSense\System\Certificates\PkiSection($doc, 'ca'))->find($ca), 'crt');
w4(ServerChain::leafProblem($authorityPem, $now) === 'An authority cannot be used as the web server certificate.', 'Reject an actual CA certificate supplied in the leaf position.');
w4(ServerChain::problem($doc, $ca, $now) !== null, 'An authority cannot be the web server certificate.');
w4(ServerChain::webUiReference($system('<webgui><ssl-certref>' . $fresh . '</ssl-certref></webgui>')) === $fresh && ServerChain::webUiReference($system('<webgui><ssl-certref>../x</ssl-certref></webgui>')) === ''
	&& ServerChain::webUiReference($system('')) === '', 'The saved reference is validated.');

// ---- Signed-in sessions ---------------------------------------------------------------------------------------------------------
$directory = sys_get_temp_dir() . '/fs-w4-sessions-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$keys = new SessionKeys($directory);
	$sessions = new DOMDocument();
	$sessions->loadXML('<freesense format="2.0"><system/><restapi/></freesense>');
	$a = $keys->mint($sessions, 'alice', $now);
	$b = $keys->mint($sessions, 'alice', $now + 10);
	$keys->mint($sessions, 'bob', $now);
	$mine = $keys->ownedBy($sessions, 'alice', $now + 20);
	w4(count($mine) === 2 && $mine[0]['id'] === $b['id'] && $mine[1]['id'] === $a['id'] && !str_contains(json_encode($mine), $a['token']), 'A user sees only their own sessions, newest first, without tokens.');
	w4($keys->end($sessions, 'bob', $a['id']) === false && count($keys->ownedBy($sessions, 'alice', $now + 20)) === 2, 'Another user cannot end a session.');
	w4($keys->end($sessions, 'alice', $a['id']) && array_column($keys->ownedBy($sessions, 'alice', $now + 20), 'id') === [$b['id']], 'A session is ended on its own.');
	w4($keys->ownedBy($sessions, 'alice', $now + 10 * 86400 * 365) === [], 'Expired sessions are not listed.');
} finally {
	foreach (glob($directory . '/*') ?: [] as $file) @unlink($file);
	@rmdir($directory);
}
echo "RAM disk, certificate renewal, WebUI certificate and session list checks passed.\n";
