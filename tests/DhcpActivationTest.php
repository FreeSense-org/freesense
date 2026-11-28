<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\WanLease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

$dir = sys_get_temp_dir() . '/fs-dhcp-policy-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$config = new ConfigurationStore($dir);
	$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan><opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
		. '<firewall><rule id="11111111111111111111111111111111" enabled="true" interface="wan" action="pass"'
		. ' protocol="tcp" destination_port="443" source="any" destination="192.0.2.2"/><rule id="22222222222222222222222222222222" enabled="true" interface="opt1" action="pass" protocol="tcp" destination_port="9443" source="any" destination="any"/></firewall></freesense>';
	$config->save($xml);
	$lease = static function (string $router, int $duration = 600, string $address = '198.51.100.2'): WanLease {
		$expires = gmdate('w Y/m/d H:i:s', time() + $duration);
		$text = "lease {\n  interface \"em1\";\n  fixed-address $address;\n  option subnet-mask 255.255.255.0;\n  option routers $router;\n  expire $expires;\n}";
		return WanLease::observation($text, 'em1', $address, 24, $router, time());
	};
	$current = $lease('198.51.100.1');
	$observe = static function () use (&$current): ?WanLease { return $current; };
	$kernel = new TestPacketFilter();
	$journal = new ActivationJournal($dir);
	$service = new PolicyActivation($config, $journal, $kernel, $observe);
	$compile = static fn(): SavedCandidate => SavedCandidate::fromDocument($config->document(), observe: $observe);
	$first = $compile();
	$g1 = hash('sha256', $first->text);
	$kernel->fault = 'after';
	rejectActivation(fn() => $service->apply($g1), Error::class);
	verifyActivation($service->dhcpReturnStatus(static fn() => true)['phase'] === 'pending', 'First approved transition disappeared from status.');
	$kernel->fault = '';
	verifyActivation($service->recover() === $g1 && !$journal->read()['current']['withdrawn'], 'G1 approval failed.');

	$afterApproval = file_get_contents("$dir/firewall-generations.json");
	$loads = $kernel->loads;
	$current = $lease('198.51.100.1', 900);
	$service->reconcileDhcp();
	verifyActivation($kernel->loads === $loads && file_get_contents("$dir/firewall-generations.json") === $afterApproval, 'An unchanged tuple churned policy.');
	$current = $lease('198.51.100.254');
	$g2 = hash('sha256', $compile()->text);
	verifyActivation($g2 !== $g1, 'A change of gateway reused the approval digest.');
	$kernel->fault = 'after-retire';
	rejectActivation(fn() => $service->reconcileDhcp(), Error::class);
	verifyActivation($journal->read()['pending']['operation'] === 'withdraw', 'Interrupted state retirement lost its pending operation.');
	$kernel->fault = '';
	$service->recover();
	$closed = hash('sha256', $first->closedLeasePolicy()->text);
	$status = $service->status();
	verifyActivation($status['active_sha256'] === $closed && $status['last_confirmed_sha256'] === $g1
		&& $status['lease_return']['phase'] === 'withdrawn' && $status['previous_sha256'] === null, 'Withdrawal replaced approval or rollback history.');
	verifyActivation($service->withActive(static fn($doc, $candidate) => $candidate->leaseClosed), 'Dependent service saw an open permission while withdrawn.');
	verifyActivation($kernel->retiredLabels === [$first->leaseLabel, $first->leaseLabel], 'Recovery failed to repeat the exact label retirement.');
	rejectActivation(fn() => $service->apply($g1), DomainException::class);
	verifyActivation($service->apply($g2) === $g2 && $service->status()['previous_sha256'] === $g1, 'Changed tuple could not be approved.');
	$current = null;
	$service->reconcileDhcp();
	$current = $lease('198.51.100.254');
	$service->reconcileDhcp();
	verifyActivation($service->status()['active_sha256'] === $g2, 'An unchanged approval could not reopen.');
	$kernel->reset();
	$current = null;
	$service->recover();
	verifyActivation($journal->read()['current']['withdrawn'] && $kernel->native['enabled'], 'Cold recovery opened a WAN lease without observation.');
	$current = $lease('198.51.100.1');
	verifyActivation($service->rollback($service->status()['active_sha256']) === $g1, 'Rollback did not check the previous lease before opening it.');
	$current = $lease('198.51.100.1', address: '198.51.100.3');
	verifyActivation(hash('sha256', $compile()->text) !== $g1, 'A changed local address reused the approval digest.');
	$service->reconcileDhcp();
	verifyActivation($service->status()['lease_return']['phase'] === 'withdrawn', 'A different WAN address used the old approval.');
	rejectActivation(fn() => $service->apply($g1), DomainException::class);
	$current = $lease('198.51.100.1');
	$service->reconcileDhcp();
	verifyActivation($service->status()['active_sha256'] === $g1, 'Restoring the approved address did not reopen its rules.');
	$foreign = $kernel->native;
	$kernel->native['filter_sha256'] = str_repeat('e', 64);
	rejectActivation(fn() => $service->reconcileDhcp(), \FreeSense\Firewall\Activation\ActivationConflict::class);
	verifyActivation($kernel->native['filter_sha256'] === str_repeat('e', 64), 'The observer overwrote foreign rules.');
	$kernel->native = $foreign;
	$service->reconcileDhcp(withdraw: true);
	verifyActivation($journal->read()['current']['withdrawn'] && $service->dhcpReturnStatus(static fn() => true)['phase'] === 'withdrawn',
		'Explicit observer stop did not close the local WAN permission.');
	// Lose the lease after PF accepts a reviewed target but before retiring old states.
	// Reconstruct the journal with a fresh activation owner to model a new observer.
	$current = $lease('198.51.100.254');
	$kernel->fault = 'after';
	rejectActivation(fn() => $service->apply($g2), Error::class);
	$current = null;
	$kernel->fault = '';
	$service = new PolicyActivation($config, new ActivationJournal($dir), $kernel, $observe);
	$service->reconcileDhcp();
	verifyActivation($journal->read()['pending'] === null && $service->status()['lease_return']['phase'] === 'withdrawn',
		'A restarted observer left a partially applied generation open after its lease disappeared.');
	verifyActivation(in_array($journal->read()['current']['candidate']->leaseLabel, $kernel->retiredLabels, true),
		'The partially loaded target kept states across interruption.');
	// An interrupted timer write with a lost lease may withdraw only on the original assignments.
	$current = $lease('198.51.100.1');
	$enabled = str_replace('</freesense>', '<system><lb_use_sticky/><srctrack>20</srctrack></system></freesense>', $xml);
	$config->save($enabled); $g3 = hash('sha256', $compile()->text);
	$kernel->fault = 'before-timeout'; rejectActivation(fn()=>$service->apply($g3),Error::class);
	$current = null; $kernel->fault = ''; $beforeDrift = $kernel->native;
	$config->save(str_replace('<if>em2</if>','<if>em3</if>',$enabled));
	rejectActivation(fn()=>$service->recover(),DomainException::class);
	verifyActivation($kernel->native === $beforeDrift,'Interrupted option recovery installed a closed rule on a reassigned OPT.');
	$config->save($enabled); $service->recover();
	verifyActivation($journal->read()['current']['withdrawn'] && $kernel->native['source_tracking_timeout'] === 20
		&& $journal->read()['current']['candidate']->closedLeasePolicy()->sourceTrackingTimeout === 20,
		'Interrupted apply did not close the expired lease with the reviewed timer after restoring assignments.');
	// Persistence rejects invented phases and a closed representation used as the approval.
	$file = "$dir/firewall-generations.json";
	$bytes = file_get_contents($file);
	$bad = json_decode($bytes, true, flags: JSON_THROW_ON_ERROR);
	$bad['current']['withdrawn'] = 'yes';
	file_put_contents($file, json_encode($bad, JSON_THROW_ON_ERROR));
	rejectActivation(fn() => (new ActivationJournal($dir))->read(), RuntimeException::class);
	file_put_contents($file, $bytes);
	$config->save(str_replace('<if>em2</if>', '<if>em3</if>', $xml));
	$kernel->reset();
	$loads = $kernel->loads;
	rejectActivation(fn() => $service->recover(), DomainException::class);
	verifyActivation($kernel->loads === $loads && $kernel->native['empty'], 'Cold recovery replayed an OPT rule on a reassigned device.');
	echo "Lease-bound approval, observation, withdrawal, retirement retry, cold recovery and rollback passed.\n";
} finally {
	foreach (glob("$dir/*") as $file) unlink($file);
	rmdir($dir);
}
