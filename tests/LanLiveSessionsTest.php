<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ConsoleEnrollment;
use FreeSense\Auth\LanManagement;
use FreeSense\Auth\PairedStatusKey;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Live\LanLiveSessions;
use FreeSense\Live\StatusTicketContext;
use FreeSense\Network\Interfaces\InterfaceSnapshot;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
function expectGrant(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}
function refusesGrant(Closure $operation, string $reason): void {
	try {
		$operation();
	} catch (RuntimeException|InvalidArgumentException|DomainException) {
		return;
	}
	throw new RuntimeException($reason);
}
$dir = sys_get_temp_dir() . '/fs-lan-grants-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$store->initialize();
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>';
$store->save($xml);
$now = time();
$epoch = hash('sha256', 'first worker instance');
$policy = true;
$reviews = $samples = 0;
$failSample = false;
$snapshot = IfconfigFixture::snapshot("em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n");
$clock = static function () use (&$now): int { return $now; };
$permit = static function (callable $operation) use ($store, &$policy, &$reviews, &$now, $snapshot): mixed {
	++$reviews;
	$doc = $store->document();
	$approved = LanManagement::fromDocument($doc);
	if (!$policy || $approved === null || $approved->expires <= $now || !PairedStatusKey::present($doc, $approved->keyId, $approved->expires)) {
		throw new DomainException('Withdrawn approval.');
	}
	$approved->requireBinding($doc);
	return $operation($doc, $approved, $snapshot);
};
$instance = static function () use (&$epoch): ?string { return $epoch; };
$sample = static function (DOMDocument $doc, InterfaceSnapshot $observed) use (&$samples, &$failSample, $snapshot): array {
	++$samples;
	expectGrant($observed === $snapshot, 'Live sample did not reuse the reviewed native observation');
	if ($failSample) {
		throw new InvalidArgumentException('Synthetic collector failure');
	}
	return [['name' => 'lan', 'device' => 'em1']];
};
$systemRuns = 0;
$system = static function (int $at) use (&$systemRuns): array { ++$systemRuns; return ['at' => $at, 'cpu' => null]; };
$new = static fn() => new LanLiveSessions($permit, $instance, $sample, $clock, $system);
$live = $new();
$peer = '192.0.2.30';
$origin = 'https://192.0.2.1:8443';
$id = bin2hex(random_bytes(6));
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$endpoint = LanManagement::propose($store->document(), '192.0.2.0/24', 8443, $id, hash('sha256','cert'), $now+5000);
$keys = new ConsoleEnrollment($store, $clock);
$keys->enroll($endpoint, hash('sha256', $secret));
$identity = $endpoint->authenticate($store->document(), "Bearer fsk_{$id}_$secret", $now);
$issue = static fn() => $live->issue($endpoint, $identity, $peer);
$redeem = static fn(string $ticket, string $source = '192.0.2.30', string $authority = 'https://192.0.2.1:8443') =>
	$live->control(['op'=>'redeem', 'ticket'=>$ticket, 'peer'=>$source, 'origin'=>$authority])['handle'];
$poll = static fn(array $handles, array $ready, array $types = ['interfaces']) => $live->control(['op'=>'sample','handles'=>$handles,'ready'=>$ready,'types'=>$types]);
try {
	expectGrant(StatusTicketContext::httpsOrigin('192.0.2.1',443) === 'https://192.0.2.1' && StatusTicketContext::origin($endpoint) === $origin, 'Canonical authority');
	$ticket = $issue();
	expectGrant($redeem($ticket,'192.0.2.31') === null && $redeem($ticket,$peer,'https://192.0.2.1') === null, 'Source/authority stolen');
	$first = $redeem($ticket);
	$second = $redeem($issue());
	expectGrant(is_string($first) && is_string($second) && $first !== $second && $first !== $ticket && $redeem($ticket) === null, 'Single use or handle entropy');
	$count = $reviews;
	$result = $poll([$first,$second], [$first,$second]);
	expectGrant($reviews === $count+1 && $samples === 1 && $result === ['authorized'=>[$first,$second],
		'grants'=>[$first=>['interfaces'],$second=>['interfaces']],'samples'=>['interfaces'=>[['name'=>'lan','device'=>'em1']]]],
		'One active permit and one shared sample per tick');
	$count = $reviews;
	expectGrant($poll([$first,$second], [])['samples'] === [] && $samples === 1 && $reviews === $count+1, 'Blocked connections skipped authorization or collected unnecessarily');
	// A type needs its own read permission: this paired key reads interfaces only, so a system request collects nothing.
	$before = $systemRuns;
	$both = $poll([$first,$second], [$first,$second], ['interfaces','system']);
	expectGrant($systemRuns === $before && array_keys($both['samples']) === ['interfaces'] && $both['grants'][$first] === ['interfaces'],
		'System sample collected without its permission');
	refusesGrant(fn() => $poll([$first], [$first], ['pf-counters']), 'Unknown live type accepted by the broker');
	refusesGrant(fn() => $live->control(['op'=>'sample','handles'=>[$first],'ready'=>[$first]]), 'Old three-field sample request accepted');
	$live->control(['op'=>'release','handle'=>$first]);
	expectGrant($poll([$first,$second],[$second])['authorized'] === [$second], 'Release retained a stream grant');
	$failSample = true;
	refusesGrant(fn() => $poll([$second],[$second]), 'Sampler failure returned successful authorization');
	$failSample = false;
	$policy = false;
	expectGrant($poll([$second],[$second]) === ['authorized'=>[],'grants'=>[],'samples'=>[]], 'Removed confirmed policy kept delivering');
	$policy = true;
	expectGrant($poll([$second],[$second])['authorized'] === [], 'Previous session returned when policy was restored');
	$saved = $store->read();
	foreach (['/freesense/system/user/priv[.="page-status-interfaces"]' => 'page-unrelated',
		'/freesense/lan_management/client' => '192.0.2.31',
		'/freesense/lan_management/port' => '8444'] as $path => $value) {
		$held = $redeem($issue());
		$store->editDocument(static function (DOMDocument $doc) use ($path, $value): void {
			(new DOMXPath($doc))->query($path)->item(0)->textContent = $value;
		});
		expectGrant($poll([$held], [$held])['authorized'] === [], 'Changed permission, approved peer or authority retained its handle');
		$store->save($saved);
		expectGrant($poll([$held], [$held])['authorized'] === [], 'Restoring policy resurrected a withdrawn handle');
	}
	$ticket = $issue();
	$now += 30;
	expectGrant($redeem($ticket) === null, 'Expired ticket redeemed');
	$orphan = $redeem($issue());
	$now += 300;
	expectGrant($poll([$orphan],[$orphan])['authorized'] === [], 'Orphan handle survived five minutes');
	$old = $redeem($issue());
	$ticket = $issue();
	$epoch = hash('sha256', 'restarted worker');
	expectGrant($redeem($ticket) === null && $poll([$old],[$old])['authorized'] === [], 'Worker restart retained pending or open grants');
	$old = $redeem($issue());
	$ticket = $issue();
	$restarted = $new();
	expectGrant($restarted->control(['op'=>'redeem','ticket'=>$ticket,'peer'=>$peer,'origin'=>$origin]) === ['handle'=>null]
		&& $restarted->control(['op'=>'sample','handles'=>[$old],'ready'=>[$old],'types'=>['interfaces']])['authorized'] === [], 'Restarted broker reused grants');
	$epoch = null;
	expectGrant(!$live->available(), 'Stopped worker advertised live');
	refusesGrant($issue, 'Stopped worker issued a ticket');
	$epoch = hash('sha256', 'another worker');
	$handles=[];
	for ($i=0; $i<16; ++$i) {
		$handles[]=$redeem($issue());
	}
	expectGrant(count(array_unique($handles)) === 16 && $redeem($issue()) === null, 'Per-instance session ceiling');
	refusesGrant(fn() => $poll($handles, [str_repeat('x',43)]), 'Unknown ready handle accepted');
	refusesGrant(fn() => $poll([...$handles,$handles[0]], []), 'Oversized group accepted');
	$epoch = hash('sha256','capacity reset');
	for ($i=0; $i<128; ++$i) {
		$issue();
	}
	refusesGrant($issue,'Per-instance ticket ceiling');
	$epoch=hash('sha256','last worker');
	$now = $endpoint->expires - 1;
	$old=$redeem($issue());
	++$now;
	expectGrant($poll([$old], [$old])['authorized'] === [], 'An open handle outlived its paired status key');
	$now -= 10;
	$old=$redeem($issue());
	$held=$issue();
	$keys->rotate($endpoint,bin2hex(random_bytes(6)),hash('sha256',random_bytes(32)),$now+100);
	expectGrant($redeem($held) === null && $poll([$old],[$old])['authorized'] === [], 'Rotation retained prior authorization');
	refusesGrant($issue,'A stale authenticated reader issued after rotation');
} finally {
	foreach (glob("$dir/*") as $file) {
		unlink($file);
	}
	rmdir($dir);
}
echo "Bound LAN tickets, supervised restart, shared sampling, current policy, limits, expiry and rotation passed.\n";
