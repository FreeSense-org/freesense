<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// What each synchronization switch carries, what stays per node, held back drafts and how the receiver activates.
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Voucher\VoucherLedger;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ha\HaAutoSync;
use FreeSense\System\Ha\HaPeerClient;
use FreeSense\System\Ha\HaPeerResponse;
use FreeSense\System\Ha\HaPeerTarget;
use FreeSense\System\Ha\HaPeerTransport;
use FreeSense\System\Ha\HaPolicyGate;
use FreeSense\System\Ha\HaSendHold;
use FreeSense\System\Ha\HaServiceOwners;
use FreeSense\System\Ha\HaStandbyState;
use FreeSense\System\Ha\HaStandbyWatch;
use FreeSense\System\Ha\HaSyncApplier;
use FreeSense\System\Ha\HaSyncPassword;
use FreeSense\System\Ha\HaSyncReceiver;
use FreeSense\System\Ha\HaSyncService;
use FreeSense\System\Ha\HaSyncStatus;
use FreeSense\System\Ha\SyncPayload;
use FreeSense\System\Ha\SyncSections;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function doc(string $inner): DOMDocument {
	$document = new DOMDocument();
	check($document->loadXML('<freesense format="2.0">' . $inner . '</freesense>'), 'The fixture is well-formed.');
	return $document;
}

/** The text of every match, in order. */
function texts(DOMDocument $document, string $query): array {
	return array_map(static fn(DOMNode $node): string => $node->textContent, iterator_to_array((new DOMXPath($document))->query($query)));
}

/** @return array<string,mixed> */
function sync(DOMDocument $source, DOMDocument $target, array $flags, array $held = []): array {
	$payload = SyncPayload::build($source, $flags, false, held: $held);
	return ['applied' => SyncPayload::decode(json_decode($payload->json(), true))->apply($target), 'payload' => $payload];
}

$admin = '<system><user><name>admin</name><uid>0</uid></user></system>';

// 1. Every switch sends something real: for each part a marked element of the sender reaches an empty receiver, nothing else does.
foreach (SyncSections::standard()->all() as $flag => $section) {
	if ($flag === 'synchronizeusers' || $flag === 'synchronizevirtualip') {
		continue; // Their filters are covered by HaSyncTest.
	}
	$inner = $expected = [];
	foreach ($section->parts as [$parent, $tag]) {
		$element = "<$tag><probe>$flag-$tag</probe></$tag>";
		$parent === '' ? $inner[] = $element : $inner[] = "<$parent>$element</$parent>";
	}
	$source = doc(implode('', $inner) . '<untouched><probe>never</probe></untouched>');
	$target = doc($admin);
	sync($source, $target, [$flag]);
	$received = texts($target, '//probe');
	foreach ($section->parts as [, $tag]) {
		// OpenVPN takes the certificates along, which this source does not have.
		check(in_array("$flag-$tag", $received, true), "$flag carries $tag.");
	}
	check(!in_array('never', $received, true), "$flag sends nothing else.");
}

// 2. The parts 1.2 sent per switch.
$parts = [];
foreach (SyncSections::standard()->all() as $flag => $section) {
	$parts[$flag] = array_column($section->parts, 1);
}
check($parts['synchronizedhcpd'] === ['dhcpd', 'kea'] && $parts['synchronizekea6'] === ['dhcpdv6', 'kea6'] && $parts['synchronizednsforwarder'] === ['unbound', 'dnsmasq']
	&& $parts['synchronizecaptiveportal'] === ['captiveportal', 'voucher'] && $parts['synchronizedhcrelay'] === ['dhcrelay'] && $parts['synchronizedhcrelay6'] === ['dhcrelay6']
	&& $parts['synchronizewol'] === ['wol'] && $parts['synchronizeipsec'] === ['ipsec'] && $parts['synchronizeopenvpn'] === ['openvpn']
	&& $parts['synchronizetrafficshaper'] === ['shaper'] && $parts['synchronizetrafficshaperlimiter'] === ['dnshaper']
	&& in_array('rule_separators', $parts['synchronizerules'], true) && in_array('npt', $parts['synchronizenat'], true), 'Switches carry the sections.');
$openvpn = SyncPayload::build(doc('<openvpn/><ca><refid>a</refid></ca>'), ['synchronizeopenvpn'], false);
check($openvpn->flags() === ['synchronizeopenvpn', 'synchronizecerts'], 'OpenVPN takes the certificates with it.');

// 3. No XMLRPC Sync: not sent, and the receiver keeps its own, in place.
$sender = doc('<firewall><rule id="a"/><rule id="mine" no_config_sync="true"/><rule id="b"/></firewall>'
	. '<port_forwards><forward><id>f1</id></forward><forward><id>f2</id><no_sync>true</no_sync></forward></port_forwards>'
	. '<nat><outbound><mode>hybrid</mode><mapping><id>o1</id></mapping><mapping><id>o2</id><no_sync>true</no_sync></mapping></outbound></nat>'
	. '<npt><mapping><id>n1</id><no_sync>true</no_sync></mapping><mapping><id>n2</id></mapping></npt>'
	. '<aliases><alias><name>shared</name></alias><alias><name>local</name><nosync/></alias></aliases>'
	. '<rule_separators><separator><id>s</id><tab>lan</tab><color>info</color><text>T</text><position>2</position></separator></rule_separators>');
$payload = SyncPayload::build($sender, ['synchronizerules', 'synchronizenat', 'synchronizealiases'], false);
$json = $payload->json();
foreach (['mine', 'f2', 'o2', 'n1', '>local<'] as $hidden) {
	check(!str_contains(json_decode($json, true)['sections']['synchronizerules'][0] . implode('', json_decode($json, true)['sections']['synchronizenat'])
		. json_decode($json, true)['sections']['synchronizealiases'][0], $hidden), "The marked entry $hidden is not sent.");
}
check(str_contains(json_decode($json, true)['sections']['synchronizerules'][4], '<position>1</position>'), 'A separator does not count rules the peer does not get.');
$receiver = doc($admin . '<firewall><rule id="top" no_config_sync="true"/><rule id="a"/><rule id="own" no_config_sync="true"/><rule id="b"/><rule id="gone"/></firewall>'
	. '<port_forwards><forward><id>own-forward</id><no_sync>true</no_sync></forward><forward><id>old</id></forward></port_forwards>'
	. '<npt><mapping><id>own-npt</id><no_sync>true</no_sync></mapping></npt>'
	. '<nat><outbound><mode>automatic</mode><mapping><id>own-out</id><no_sync>true</no_sync></mapping></outbound></nat>'
	. '<aliases><alias><name>own-alias</name><nosync/></alias></aliases>');
SyncPayload::decode(json_decode($json, true))->apply($receiver);
check(texts($receiver, '//firewall/rule/@id') === ['top', 'a', 'own', 'b'], 'Rules: the peer\'s own entries stay after their predecessors.');
check(texts($receiver, '//port_forwards/forward/id') === ['own-forward', 'f1'], 'Port forwards keep the peer\'s own entries.');
check(texts($receiver, '//outbound/mapping/id') === ['own-out', 'o1'] && texts($receiver, '//outbound/mode') === ['hybrid'], 'Outbound NAT keeps them too.');
check(texts($receiver, '//npt/mapping/id') === ['own-npt', 'n2'], 'NPt keeps them too.');
check(texts($receiver, '//aliases/alias/name') === ['own-alias', 'shared'], 'Aliases marked nosync stay.');
// The sender has no such section at all: only the receiver's own entries remain.
sync(doc(''), $receiver, ['synchronizenat']);
check(texts($receiver, '//port_forwards/forward/id') === ['own-forward'] && texts($receiver, '//npt/mapping/id') === ['own-npt']
	&& texts($receiver, '//outbound/mapping/id') === ['own-out'], 'Removing everything on the sender never removes the peer\'s own entries.');

// 4. Per node settings: Kea high availability, captive portal and voucher addresses of the other node.
$sender = doc('<dhcpd><lan><enable/></lan></dhcpd><kea><dnsreg/><loglevel>debug</loglevel><ha><enable/><role>primary</role></ha></kea>'
	. '<dhcpdv6/><kea6><ha><role>primary</role></ha></kea6>'
	. '<captiveportal><zone1><zoneid>2</zoneid><enable/></zone1></captiveportal><voucher><zone1><enable/><roll><number>1</number></roll></zone1></voucher>');
$receiver = doc($admin . '<kea><loglevel>info</loglevel><ha><role>standby</role></ha></kea><kea6><ha><role>standby</role></ha></kea6>'
	. '<captiveportal><zone1><enablebackwardsync/><backwardsyncip>192.0.2.1</backwardsyncip></zone1><old><zoneid>3</zoneid></old></captiveportal>'
	. '<voucher><zone1><vouchersyncpass>own</vouchersyncpass></zone1></voucher>');
$result = sync($sender, $receiver, ['synchronizedhcpd', 'synchronizekea6', 'synchronizecaptiveportal']);
check(!str_contains($result['payload']->json(), 'primary'), 'The sender\'s Kea HA settings are never sent.');
check(texts($receiver, '//kea/ha/role') === ['standby'] && texts($receiver, '//kea6/ha/role') === ['standby'] && texts($receiver, '//kea/loglevel') === ['debug']
	&& count(texts($receiver, '//kea/dnsreg')) === 1, 'Kea settings follow the sender; high availability stays per node.');
check(texts($receiver, '//captiveportal/zone1/backwardsyncip') === ['192.0.2.1'] && count(texts($receiver, '//captiveportal/zone1/enablebackwardsync')) === 1
	&& texts($receiver, '//voucher/zone1/vouchersyncpass') === ['own'] && texts($receiver, '//voucher/zone1/roll/number') === ['1']
	&& texts($receiver, '//captiveportal/old') === [], 'Zones and rolls follow the sender, zones it removed go, node addresses stay.');

// 5. Voucher usage: only a changed or removed roll starts again.
$ledger = new VoucherLedger(new PortalDatabase(':memory:'));
$rolls = static fn(string $second): DOMDocument => doc('<voucher><z><roll><number>1</number><minutes>10</minutes><count>8</count></roll>'
	. "<roll><number>2</number><minutes>$second</minutes><count>8</count></roll></z></voucher>");
$ledger->rolls($rolls('10'), 'z');
$ledger->mark('z', 1, 3);
$ledger->mark('z', 2, 3);
HaServiceOwners::forgetChangedRolls($rolls('10'), $rolls('20'), $ledger);
$ledger->rolls($rolls('20'), 'z');
check($ledger->used('z', 1, 3) && !$ledger->used('z', 2, 3), 'An unchanged roll keeps this node\'s usage.');

// 6. Certificates a synchronized setting names go along when certificates as a whole are not selected.
$sender = doc('<unbound><enable/><sslcertref>web</sslcertref></unbound><cert><refid>web</refid><caref>root</caref><crt>new</crt></cert><cert><refid>other</refid></cert>'
	. '<ca><refid>root</refid></ca>');
$receiver = doc($admin . '<cert><refid>web</refid><crt>old</crt></cert><cert><refid>mine</refid></cert>');
$result = sync($sender, $receiver, ['synchronizednsforwarder']);
check(count($result['payload']->certificates) === 2 && texts($receiver, '/*/cert/refid') === ['web', 'mine'] && texts($receiver, '/*/cert/crt') === ['new']
	&& texts($receiver, '/*/ca/refid') === ['root'], 'The resolver certificate and its authority are added or updated; nothing is removed.');
check(SyncPayload::build($sender, ['synchronizednsforwarder', 'synchronizecerts'], false)->certificates === [], 'Not twice when certificates are selected.');
try {
	SyncPayload::decode(['certificates' => ['<system/>']] + json_decode($result['payload']->json(), true));
	throw new RuntimeException('Only certificates travel outside the sections.');
} catch (InvalidArgumentException) {
}

// 7. The sender holds back what it has not applied itself.
$hold = new HaSendHold(['firewall' => static fn(): bool => true, 'routes' => static fn(): bool => false,
	'vips' => static fn(): bool => throw new RuntimeException('unknown'), 'ipsec' => static fn(): bool => false]);
$flags = ['synchronizerules', 'synchronizenat', 'synchronizestaticroutes', 'synchronizevirtualip', 'synchronizewol', 'synchronizetrafficshaper'];
check($hold->held(doc(''), $flags) === ['synchronizerules', 'synchronizenat', 'synchronizetrafficshaper', 'synchronizevirtualip'],
	'Unapplied firewall changes hold every firewall switch; an area that cannot be checked is held too.');
$held = SyncPayload::build(doc('<firewall><rule id="draft"/></firewall><wol/>'), ['synchronizerules', 'synchronizewol'], false, held: ['synchronizerules']);
check($held->flags() === ['synchronizewol'] && $held->held === ['synchronizerules'] && !str_contains($held->json(), 'draft'), 'A held switch sends no data.');

// 8. The receiver activates what was sent, never its own drafts, and says why not.
final class Gate implements HaPolicyGate {
	public string $active = '';
	public ?string $previous = null;
	public bool $fail = false;
	/** @var list<string> */
	public array $rolledBack = [];
	public function __construct(private ConfigurationStore $store) {
		$this->active = $this->saved();
	}
	public function saved(): string {
		return hash('sha256', implode(',', texts($this->store->document(), '//firewall/rule/@id')));
	}
	public function state(): array {
		return ['clean' => $this->saved() === $this->active, 'fingerprint' => $this->saved(), 'active' => $this->active, 'previous' => $this->previous];
	}
	public function activate(): array {
		if ($this->fail) {
			throw new RuntimeException('pfctl: /tmp/secret syntax error');
		}
		$this->previous = $this->active;
		$this->active = $this->saved();
		return ['sha' => $this->active, 'previous' => $this->previous];
	}
	public function rollback(string $sha, string $previous): void {
		$this->rolledBack[] = $sha;
		$this->active = $previous;
	}
}
$directory = sys_get_temp_dir() . '/fs20-haparity-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save('<freesense format="2.0">' . $admin . '<firewall><rule id="r1"/></firewall></freesense>');
	$gate = new Gate($store);
	$state = new HaStandbyState($directory . '/standby.json');
	$now = 1800000000;
	$notices = [];
	$notify = static function ($notice) use (&$notices): void {
		$notices[] = $notice;
	};
	$wakes = 0;
	$applier = new HaSyncApplier(null, ['synchronizewol' => static function () use (&$wakes): string {
		++$wakes;
		return 'ok';
	}], $gate, $state, static function () use (&$now): int {
		return $now;
	}, $notify);
	$send = static fn(string $rules, array $held = []): array => $applier->receive($store, new HaSyncReceiver(),
		SyncPayload::build(doc("<firewall>$rules</firewall><wol/>"), ['synchronizerules', 'synchronizewol'], false, held: $held)->json(), static fn() => null);

	$first = $send('<rule id="r2"/>');
	check($first['results']['synchronizerules'] === ['state' => HaSyncApplier::APPLIED, 'message' => HaSyncApplier::ACTIVATED] && $gate->active === $gate->saved()
		&& $first['verify'] === $gate->active && $state->read()['verify']['deadline'] === $now + HaSyncApplier::VERIFY_SECONDS, 'A received policy is activated.');
	$watch = new HaStandbyWatch($gate, $state, $notify);
	check($watch->expire($now + 10) === null && !$watch->confirm(str_repeat('0', 64)) && $watch->confirm($first['verify']) && $state->read()['verify'] === null
		&& $watch->expire($now + 1000) === null, 'The sender\'s second call keeps the policy.');

	$ran = $wakes;
	$send('<rule id="r2"/>');
	check($ran === 1 && $wakes === 1, 'A service whose settings did not change is not applied again.');

	// Without that call the previous policy comes back, and the same policy is not tried again.
	$old = $gate->active;
	$lost = $send('<rule id="lockout"/>');
	$now += HaSyncApplier::VERIFY_SECONDS;
	check($watch->expire($now) === HaStandbyWatch::RESTORED && $gate->active === $old && $gate->rolledBack === [$lost['verify']]
		&& $state->read()['results']['synchronizerules']['state'] === HaSyncApplier::FAILED && count($notices) === 1, 'An unconfirmed policy is rolled back and announced.');
	$again = $send('<rule id="lockout"/>');
	check($again['results']['synchronizerules']['message'] === HaSyncApplier::REFUSED && $gate->active === $old && !isset($again['verify']), 'It is not activated again.');
	$other = $send('<rule id="r3"/>');
	check($other['results']['synchronizerules']['state'] === HaSyncApplier::APPLIED, 'A different policy replaces the refused draft.');
	$watch->confirm($other['verify']);

	// A refresh of the running generation (schedules, gateways) does not disarm the guard; an apply here does.
	$refreshed = $send('<rule id="r3b"/>');
	$gate->active = str_repeat('1', 64);
	$now += HaSyncApplier::VERIFY_SECONDS;
	check($watch->expire($now) === HaStandbyWatch::RESTORED && end($gate->rolledBack) === str_repeat('1', 64), 'The refreshed generation is rolled back too.');
	$replaced = $send('<rule id="r3c"/>');
	$gate->previous = $replaced['verify'];
	$now += HaSyncApplier::VERIFY_SECONDS;
	check($watch->expire($now) === null && $state->read()['verify'] === null, 'A policy applied here meanwhile is left alone.');
	$gate->active = $gate->saved();

	// A failed activation is reported without native text, and a later sync may replace its own draft.
	$gate->fail = true;
	$failed = $send('<rule id="r4"/>');
	check($failed['results']['synchronizerules'] === ['state' => HaSyncApplier::FAILED, 'message' => HaSyncApplier::NOT_ACTIVATED]
		&& in_array('synchronizerules', $failed['pending'], true) && !str_contains(json_encode([$failed, $state->read()]), 'secret')
		&& texts($store->document(), '//firewall/rule/@id') === ['r4'], 'A failed activation is saved and reported.');
	$gate->fail = false;
	$retry = $send('<rule id="r4"/>');
	check($retry['results']['synchronizerules']['state'] === HaSyncApplier::APPLIED, 'The draft an earlier sync saved is activated.');
	$watch->confirm($retry['verify']);

	// A local draft is never activated.
	$store->save(str_replace('id="r4"', 'id="local-draft"', $store->read()));
	$active = $gate->active;
	$draft = $send('<rule id="r5"/>');
	check($draft['results']['synchronizerules'] === ['state' => HaSyncApplier::FAILED, 'message' => HaSyncApplier::OWN_DRAFT] && $gate->active === $active,
		'A firewall with its own unapplied changes activates nothing and says so.');
	$second = $send('<rule id="r6"/>');
	check($second['results']['synchronizerules']['state'] === HaSyncApplier::FAILED && $gate->active === $active, 'Not on the next sync either.');
	$gate->active = $gate->saved();
	$same = $send('<rule id="r6"/>');
	check($same['results']['synchronizerules'] === ['state' => HaSyncApplier::APPLIED, 'message' => HaSyncApplier::UNCHANGED], 'Once applied here it runs.');

	// Held switches are reported on the receiver; nothing of the firewall is touched.
	$result = $send('<rule id="draft-of-sender"/>', ['synchronizerules']);
	check($result['results']['synchronizerules']['state'] === HaSyncApplier::HELD && texts($store->document(), '//firewall/rule/@id') === ['r6']
		&& $state->read()['results']['synchronizerules']['state'] === HaSyncApplier::HELD, 'The receiver shows what the sender holds back.');

	// Every switch with a service has an owner; users go through the account transaction, certificates have no service.
// The service commands start daemons: a time limit that supervises them would kill them again.
if (!str_contains(file_get_contents(dirname(__DIR__) . '/src/usr/local/FreeSense/lib/System/Ha/HaServiceOwners.php'), "['/usr/bin/timeout', '-f',")) {
	throw new RuntimeException('HA service commands must not supervise the daemons they start.');
}
	$owned = array_keys(HaServiceOwners::standard());
	$without = array_values(array_diff(array_keys(SyncSections::standard()->all()), $owned, SyncSections::FIREWALL));
	check($without === ['synchronizeusers', 'synchronizecerts'], 'Each switch takes effect through its owner.');

	// 9. The sending side: the second call, a lost peer, and the automatic synchronization.
	$peer = new class implements HaPeerTransport {
		public int $syncs = 0;
		public bool $loseConfirm = false;
		public array $passwords = [];
		public ?string $acceptOnly = null;
		public function send(HaPeerTarget $target, string $method, string $path, array $headers, string $body): HaPeerResponse {
			$reply = static fn(int $status, array $data): HaPeerResponse => new HaPeerResponse($status, json_encode($data), str_repeat('a', 64));
			if ($path === HaPeerClient::LOGIN) {
				$this->passwords[] = $password = json_decode($body, true)['password'];
				return $this->acceptOnly !== null && $password !== $this->acceptOnly ? $reply(401, [])
					: $reply(200, ['data' => ['token' => 'fsk_' . str_repeat('a', 12) . '_' . str_repeat('B', 43)]]);
			}
			if ($path === HaSyncService::RECEIVE_PATH) {
				++$this->syncs;
				return $reply(200, ['data' => ['applied' => ['synchronizewol'], 'pending' => [], 'verify' => str_repeat('b', 64),
					'results' => ['synchronizewol' => ['state' => 'applied', 'message' => 'ok']]]]);
			}
			if ($path === HaSyncService::CONFIRM_PATH && $this->loseConfirm) {
				return $reply(500, []);
			}
			return $reply(200, ['data' => []]);
		}
	};
	$sending = static fn(string $extra = ''): DOMDocument => doc('<hasync><synchronizetoip>192.0.2.9</synchronizetoip><username>sync</username>'
		. "<password>old-pass</password>$extra<synchronizewol/></hasync><system/><wol/>");
	$status = new HaSyncStatus($directory . '/status.json');
	$service = new HaSyncService(new HaPeerClient($peer), $status, static function () use (&$now): int {
		return $now;
	});
	check($service->sync($sending('<adminsync/><new_password>new-pass</new_password>'))['message'] === HaSyncService::SENT
		&& $peer->passwords === ['old-pass', 'new-pass'], 'After a synchronized password change the second call signs in with the new password.');
	$auto = new HaAutoSync($service, $status, $notify);
	$peer->syncs = 0;
	check($auto->run($sending(), $now) === HaSyncService::SENT && $auto->run($sending(), $now + 60) === null && $peer->syncs === 1,
		'A change is sent once.');
	check($auto->run(doc('<hasync><synchronizewol/></hasync>'), $now) === null, 'A node without a target sends nothing.');
	$peer->loseConfirm = true;
	$changed = $sending();
	$changed->documentElement->appendChild($changed->createElement('x'));
	(new DOMXPath($changed))->query('/*/wol')->item(0)->appendChild($changed->createElement('wolentry'));
	check($auto->run($changed, $now) === HaSyncService::LOST && $status->read()['sync']['ok'] === false, 'A peer that cannot be reached again is a failure here.');
	$count = $peer->syncs;
	check($auto->run($changed, $now + 60) === null && $peer->syncs === $count, 'It is not retried at once.');
	$peer->loseConfirm = false;
	check($auto->run($changed, $now + HaAutoSync::RETRY) === HaSyncService::SENT, 'It is retried later.');

	// 10. The kept synchronization password.
	$accounts = $sending('<adminsync/>');
	HaSyncPassword::remember($accounts, 'someone', 'x-pass');
	check(texts($accounts, '//new_password') === [], 'Only the synchronization user counts.');
	HaSyncPassword::remember($accounts, 'sync', 'x-pass');
	check(texts($accounts, '//new_password') === ['x-pass'] && texts($accounts, '//hasync/password') === ['old-pass'], 'The new password waits for delivery.');
	$store->save('<freesense format="2.0">' . $admin . '<hasync><password>old-pass</password><new_password>x-pass</new_password></hasync></freesense>');
	HaSyncPassword::promote($store);
	check(texts($store->document(), '//hasync/password') === ['x-pass'] && texts($store->document(), '//new_password') === [], 'Then it replaces the old one.');
} finally {
	foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		if (is_file($file)) {
			unlink($file);
		}
	}
	@rmdir($directory);
}
echo "High availability sync parity checks passed.\n";
