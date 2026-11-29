<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ConsoleEnrollment;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\ManagementChange;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\Activation\FsFirewallBackend;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Diagnostics\SnapshotCollector;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';
require_once __DIR__ . '/IfconfigFixture.php';

function refused(callable $operation): void {
	try {
		$operation();
	} catch (DomainException | InvalidArgumentException) {
		return;
	}
	throw new RuntimeException('Expected a LAN management policy refusal.');
}

$directory = rtrim(sys_get_temp_dir(), '/') . '/management-change-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr>'
		. '<subnet>24</subnet></lan></interfaces></freesense>');
	$pf = new class implements FsFirewallBackend {
		public array $state;
		public function __construct() {
			$this->state = ['enabled' => false, 'empty' => true, 'filter_sha256' => hash('sha256', ''), 'nat_sha256' => hash('sha256', '')];
		}
		public function inspect(): array { return $this->state; }
		public function withPreparedWithdrawal(SavedCandidate $approvedOpen, array $expectedOpen, callable $operation): mixed {
			throw new LogicException('The static management fixture has no DHCP return generation.');
		}
		public function retireLeaseStates(SavedCandidate $previous, array $effectiveNative): void {
			throw new LogicException('The static management fixture cannot retire a DHCP return generation.');
		}
		public function retireScheduleStates(string $label): int {
			throw new LogicException('The static management fixture has no schedules.');
		}
		public function withPrepared(SavedCandidate $candidate, callable $operation): mixed {
			$next = ['enabled' => true, 'empty' => false, 'filter_sha256' => hash('sha256', $candidate->text), 'nat_sha256' => hash('sha256', '')];
			return $operation($next, fn (): array => $this->state = $next);
		}
	};
	$firewall = new PolicyActivation($store, new ActivationJournal($directory), $pf);
	$live = "em0: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> metric 0 mtu 1500\n\tinet 192.0.2.1/24\n";
	$service = new ManagementChange($store, $firewall, IfconfigFixture::collector(function () use (&$live) { return $live; }));
	$console = new ConsoleEnrollment($store);
	$baseline = $service->review();
	$endpoint = LanManagement::propose($store->document(), '192.0.2.30', 8443, '123456abcdef', str_repeat('a', 64), time() + 3600);
	$console->enroll($endpoint, hash('sha256', random_bytes(32)));
	refused(fn () => $service->apply($baseline, null));
	refused(fn () => $service->withPermit(fn () => true));
	$digest = $service->apply($baseline, $endpoint);
	$candidate = SavedCandidate::fromDocument($store->document());
	assert(
		withoutHostDefaults(
		$candidate
		->text) === "block drop all\npass quick on lo0 all\npass in quick on em0 inet proto tcp from 192.0.2.30 to 192.0.2.1 port 8443 keep state (if-bound)\n"
		. "block drop in quick inet proto tcp from any to 192.0.2.1 port 8443\n");
	assert($candidate->text === SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input())->text);
	$permit = $candidate->management->input;
	assert(array_keys($permit) === ['device','address','prefix','client','port']);
	refused(fn () => ManagementPermit::fromInput($permit + ['key' => 'forbidden']));
	foreach (['client' => '10.0.0.3', 'device' => 'lo0', 'port' => '8443', 'prefix' => 99] as $name => $bad) {
		refused(fn () => ManagementPermit::fromInput(array_replace($permit, [$name => $bad])));
	}
	assert($service->withPermit(fn ($doc, $paired) => $paired == $endpoint));
	$live .= "em1: flags=8843<UP,BROADCAST> mtu 1500\n\tinet 192.0.2.1/24\n";
	refused(fn () => $service->withPermit(fn () => true));
	$stored = new StoredPolicy($store);
	$edited = $stored->replace($stored->read()['revision'], [['enabled'=>true,'action'=>'pass','source'=>'any','destination'=>'any']]);
	refused(fn () => $service->review());
	refused(fn () => $service->apply($digest, $endpoint));
	assert($firewall->status()['active_sha256'] === $digest);
	$all = SavedCandidate::fromDocument($store->document());
	assert(strpos($all->text, 'block drop in quick inet proto tcp') < strpos($all->text, 'tag FS_LAN_PASS'));
	$stored->replace($edited['revision'], []);
	$reviewed = $service->review();
	$console->revoke($endpoint);
	assert($firewall->status()['active_sha256'] === null);
	refused(fn () => $firewall->recover());
	assert($service->apply($reviewed, null) === $baseline);
	refused(fn () => $firewall->rollback($baseline, $digest));
	assert($firewall->recover() === $baseline);
} finally {
	foreach (glob("$directory/*") as $path) {
		unlink($path);
	}
	rmdir($directory);
}
echo "Confirmed only the reviewed management change, bound the live listener, and withdrew its firewall permit.\n";
