<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The page data of the shaper browser test, read by the real page readers from a synthetic configuration. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Shaper\QueueStatistics;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Http\Firewall\LimiterInfoPage;
use FreeSense\Http\Firewall\QueueStatusPage;
use FreeSense\Http\Firewall\LimiterForm;
use FreeSense\Http\Firewall\ShaperForm;
use FreeSense\Http\Firewall\ShaperWizardForm;
use FreeSense\Http\Firewall\ShaperPage;
use FreeSense\Http\SystemCommand;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';

$dir = sys_get_temp_dir() . '/freesense-shaper-browser-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$store->save('<freesense format="2.0"><system><timezone>UTC</timezone></system><interfaces>'
	. '<wan><enable/><descr>WAN</descr><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>'
	. '<lan><enable/><descr>LAN</descr><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><descr>Guest network</descr><if>em2</if><ipaddr>192.0.3.1</ipaddr><subnet>24</subnet></opt1></interfaces></freesense>');
$run = static fn(SystemCommand $form, array $values) => $form->execute($store, ['revision' => ShaperDocument::revision($store->document())] + $values, static fn(): bool => true);
$run(ShaperWizardForm::Wizard, ['type' => 'multi', 'links' => [['interface' => 'wan', 'scheduler' => 'HFSC', 'upload' => '40', 'uploadunit' => 'Mb',
	'download' => '200', 'downloadunit' => 'Mb']], 'locals' => [['interface' => 'lan', 'scheduler' => 'HFSC']], 'voip_enable' => true,
	'voip_provider' => 'Asterisk', 'voip_uploads' => [['bandwidth' => '1', 'unit' => 'Mb']], 'voip_downloads' => [['bandwidth' => '2', 'unit' => 'Mb']],
	'games_enable' => true, 'games' => ['steam']]);
$store->editDocument(static fn(DOMDocument $doc): array => Schedules::put($doc, Schedules::draft($doc)['revision'], null,
	Schedule::of('office', 'Office hours', '', [['position' => '1,2,3,4,5', 'hour' => '8:00-17:00']], edited: true)));
$run(LimiterForm::SaveLimiter, ['enabled' => true, 'newname' => 'Download', 'description' => 'Guest download cap',
	'bandwidth' => [['bw' => '50', 'bwscale' => 'Mb', 'bwsched' => 'office']], 'aqm' => 'codel', 'sched' => 'fq_codel', 'ecn' => true]);
$run(LimiterForm::SaveLimiter, ['enabled' => true, 'newname' => 'Upload', 'bandwidth' => [['bw' => '10', 'bwscale' => 'Mb']]]);
$run(LimiterForm::SaveLimiter, ['enabled' => true, 'parent' => 'Upload', 'newname' => 'UploadPerHost', 'weight' => '50', 'mask' => 'srcaddress', 'maskbits' => '32']);

$read = static fn(ShaperPage $page, string $path) => $page->read($store, $store->document(), '/api/v1' . $path)->packet()['body']['data'];
$page = new ShaperPage();
$statistics = "altq on em1 hfsc bandwidth 40Mb queue {qInternet}\n  [ pkts:       1200  bytes:    1500000  dropped pkts:      3 bytes:    900 ]\n"
	. "  [ qlength:   0/ 50 ]\nqueue root_em1 on em1 bandwidth 40Mb {qInternet}\n  [ qlength:   0/ 50 ]\n"
	. "queue  qInternet on em1 bandwidth 40Mb hfsc ( linkshare 40Mb ) {qACK, qDefault, qVoIP}\n  [ qlength:   0/ 50 ]\n"
	. "queue   qACK on em1 bandwidth 8Mb\n  [ pkts:        500  bytes:      40000  dropped pkts:      0 bytes:      0 ]\n  [ qlength:   0/ 50 ]\n"
	. "queue   qDefault on em1 bandwidth 4Mb hfsc ( default )\n  [ pkts:        700  bytes:    1460000  dropped pkts:      3 bytes:    900 ]\n  [ qlength:   2/ 50 ]\n"
	. "queue   qVoIP on em1 bandwidth 32Kb\n  [ qlength:   0/ 50 ]\n";
echo json_encode(['shaper' => $read($page, ShaperForm::PAGE), 'queues' => $read($page, ShaperForm::QUEUES_PAGE),
	'limiters' => $read($page, LimiterForm::PAGE), 'wizards' => $read($page, ShaperWizardForm::PAGE),
	'status' => (new QueueStatusPage(new QueueStatistics(static fn(): string => $statistics)))->read($store, $store->document(), '')->packet()['body']['data'],
	'info' => (new LimiterInfoPage(static fn(array $argv): string => $argv[1] === 'pipe' ? "00001: 50.000 Mbit/s    0 ms burst 0\nq131073  50 sl. 0 flows\n" : ''))
		->read($store, $store->document(), '')->packet()['body']['data']], JSON_THROW_ON_ERROR);
array_map(unlink(...), glob("$dir/*") ?: []);
rmdir($dir);
