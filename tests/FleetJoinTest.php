<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Fleet\NodeFiles;
use FreeSense\Fleet\NodeJoin;
use FreeSense\Packages\Fleet\Status;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function joinCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function joinRefuses(Closure $operation, string $field = ''): string {
	try { $operation(); } catch (InvalidArgumentException $e) {
		joinCheck($field === '' || ($e instanceof InvalidField && $e->field === $field), 'Wrong field rejected: ' . $e->getMessage());
		return $e->getMessage();
	}
	throw new RuntimeException('Fleet must reject this fixture.');
}

$dir = sys_get_temp_dir() . '/fs-fleet-join-' . bin2hex(random_bytes(8));
mkdir($dir,0700);
mkdir($dir.'/conf',0700);
putenv('FREESENSE_CONFIG_DIR='.$dir.'/conf');
$store = new ConfigurationStore($dir.'/conf');
$store->initialize();
$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$files = new NodeFiles($store->directory);
try {
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$link = 'https://fleet.invalid:8443/fleet/join#' . bin2hex(random_bytes(6)) . '.' . $secret . '.' . bin2hex(random_bytes(32)) . '.d';
	$data = str_repeat('Q',19);
	$key = 'FLT-' . substr($data,0,4) . '-' . substr($data,4,4) . '-' . substr($data,8,4) . '-' . substr($data,12,4) . '-' . substr($data,16,3)
		. '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[ord(hash('sha256',$data,true)[0])>>3];
	$invitation = "FreeSense Fleet invitation\r\n$link\r\nKey: $key\r\n";

	// Shared validation: the same formats the browser applies.
	joinCheck(FactorySeed::invitation($invitation) === ['link'=>$link,'key'=>$key],'A complete invitation must parse, also with CRLF.');
	joinCheck(FactorySeed::invitation($link)['key'] === null,'A bare link has no key.');
	joinCheck(TextFormat::FleetInvitation->accepts($invitation) && TextFormat::FleetInvitation->accepts($link),'Invitation formats accept both layouts.');
	foreach (['', 'hello', $link . "\n" . $link, "$link\nKey: FLT-AAAA-AAAA-AAAA-AAAA-AAAA", str_replace('https','http',$link), $link . "\x01", str_repeat('a',2049)] as $bad) {
		joinCheck(FactorySeed::invitation($bad) === null && !TextFormat::FleetInvitation->accepts($bad),'Malformed invitations must be refused.');
	}
	joinCheck(TextFormat::FleetJoinKeyOrEmpty->accepts('') && TextFormat::FleetJoinKeyOrEmpty->accepts(strtolower($key))
		&& !TextFormat::FleetJoinKeyOrEmpty->accepts('FLT-1234'),'Join key format.');
	$summary = NodeJoin::check($invitation);
	joinCheck($summary['controller'] === 'https://fleet.invalid:8443' && $summary['transport'] === 'direct' && $summary['keyInInvitation'] && $summary['keyValid']
		&& preg_match('/\A[a-f0-9]{64}\z/',$summary['fingerprint']) === 1,'Check must summarise the link without the key.');
	joinCheck(!str_contains(json_encode($summary),$secret) && !str_contains(json_encode($summary),$data),'Check must not echo secrets.');
	joinCheck(NodeJoin::check($link)['keyValid'] === false && NodeJoin::check($link,$key)['keyValid'],'A separately typed key counts.');
	joinRefuses(fn() => NodeJoin::seed($link),'join_key');
	joinRefuses(fn() => NodeJoin::seed($link,'FLT-AAAA-AAAA-AAAA-AAAA-AAAA'),'join_key');
	joinRefuses(fn() => NodeJoin::seed('nonsense',$key),'invitation');
// The downloaded fleet-join.conf and the key line the form's example shows are both read.
$file = json_encode(['version' => 1, 'mode' => 'attended', 'link' => $link]);
joinCheck(str_contains($file, '\/') && NodeJoin::check($file, $key)['keyValid'], 'The controller file can be pasted as it is.');
joinCheck(NodeJoin::check("$link
Join key: $key")['keyInInvitation'], 'A Join key line is read.');
	[$json,$typed] = NodeJoin::seed($link,"  $key ");
	joinCheck($typed === $key && !str_contains($json,$data) && json_decode($json,true)['mode'] === 'attended','The staged seed carries the link only.');

	// Fake controller.
	$pair = sodium_crypto_box_keypair();
	$controllerKey = base64_encode(sodium_crypto_box_publickey($pair));
	$ec = openssl_pkey_new(['curve_name'=>'prime256v1','private_key_type'=>OPENSSL_KEYTYPE_EC]);
	$pem = openssl_pkey_get_details($ec)['key'];
	$approval = 'pending';
	$offeredRole = 'monitor';
	$calls = [];
	$fail = false;
	$controller = static function (FactorySeed $seed, string $method, string $path, string $bearer, ?array $body) use (&$approval, &$offeredRole, &$calls, &$fail, $controllerKey, $pem): array {
		$calls[] = "$method $path";
		if ($fail) throw new RuntimeException('The pinned Fleet controller is unavailable.');
		return match (true) {
			$path === '/fleet/join/begin' => ['role'=>$offeredRole,'time'=>time(),'controller_wg_pub'=>$controllerKey,'challenge'=>base64_encode(random_bytes(32))],
			$path === '/fleet/join/enroll' => ['enrollment_id'=>'e-' . bin2hex(random_bytes(10))],
			str_starts_with($path,'/fleet/join/status/') => ['state'=>$approval],
			$path === '/fleet/join/complete' => ['role'=>$offeredRole,'method'=>'wireguard','node_id'=>'node-0123456789abcdef','overlay_address'=>'fd12:3456:789a::2',
				'peers'=>[['public_key'=>$controllerKey,'endpoint'=>'fleet.invalid:51820','allowed_ips'=>['fd12:3456:789a::1/128']]],'signing_key'=>$pem],
			$path === '/fleet/join/abort' => [],
			default => throw new RuntimeException('Unexpected controller call.'),
		};
	};
	$status = new Status($store,$controller);
	$run = static fn(string $op, array $fields = []) => $store->editDocument(static fn(DOMDocument $doc) => $status->execute($op,$fields,$doc));

	joinCheck($status->values() === ['state'=>'not enrolled'],'Start state.');
	joinRefuses(fn() => $run('join',[]),'invitation');
	joinCheck($calls === [] && $files->read($files->seed) === null,'Nothing is staged or sent without an invitation.');

	(new \FreeSense\System\PrivateServiceState($files->directory))->exclusive(static function () use ($run,$invitation,$files): void {
		$message = joinRefuses(fn() => $run('join',['invitation'=>$invitation]));
		joinCheck(str_contains($message,'in progress') && $files->read($files->seed) === null,
			'A concurrent console operation must leave the submitted seed untouched and release the configuration writer.');
	});

	// A failing controller undoes the staged seed.
	$fail = true;
	joinRefuses(fn() => $run('join',['invitation'=>$link,'join_key'=>$key]));
	joinCheck($files->read($files->seed) === null && $files->read($files->pending) === null && $status->values() === ['state'=>'not enrolled'],
		'A failed join must leave nothing behind.');
	$fail = false;

	// The pinned controller's offer must match the role the local operator reviewed.
	$offeredRole = 'managed';
	joinRefuses(fn() => $run('join',['invitation'=>$invitation]));
	joinCheck($files->journal() === null && $files->read($files->seed) === null,'Unreviewed managed access was staged.');
	$offeredRole = 'monitor';
	joinRefuses(fn() => $run('join',['invitation'=>$invitation,'managed'=>true]));
	// Join, wait for approval, complete.
	$result = $run('join',['invitation'=>$invitation]);
	joinCheck($result['state'] === 'awaiting approval' && preg_match('/\A[0-9]{6}\z/',$result['code']) === 1,'Join returns the comparison code.');
	joinCheck(array_keys($result) === ['state','code'],'Join reports state and code only.');
	foreach ([$secret,$data,$key] as $secretValue) joinCheck(!str_contains(json_encode($status->values()),$secretValue),'Status must not expose invitation secrets.');
	joinRefuses(fn() => $run('join',['invitation'=>$invitation]));
	$result = $run('resume');
	joinCheck($result['state'] === 'awaiting approval' && !isset($result['settle']),'A pending controller keeps waiting.');
	$approval = 'approved';
	$result = $run('resume');
	joinCheck(($result['settle'] ?? false) === true,'Completion installs the membership and asks to settle.');
	$after = $status->values();
	joinCheck($after['state'] === 'enrolled' && $after['node'] === 'node-0123456789abcdef' && $after['role'] === 'monitor' && $after['controller'] === 'https://fleet.invalid:8443'
		&& preg_match('/\A[a-f0-9]{64}\z/',$after['fingerprint']) === 1 && !isset($after['code']),'Enrolled status shows controller, node and fingerprint.');
	joinCheck($after['origin'] === 'Disabled' && $after['management'] === 'Transport pending', 'New membership cannot start an external origin.');
	$doc = $store->document();
	$member = \FreeSense\Fleet\MonitorAccess::membership($doc);
	$consentFile = $files->directory . '/loopback-origin';
	\FreeSense\Config\PrivateFile::replace($consentFile,$member['id'] . ':' . $after['node']);
	joinCheck(\FreeSense\Fleet\NodeTransport::originEnabled($store,$doc), 'Consent must survive reboot for this membership.');
	\FreeSense\Config\PrivateFile::replace($consentFile,$member['id'] . ':node-0000000000000000');
	joinCheck(!\FreeSense\Fleet\NodeTransport::originEnabled($store,$doc), 'A different node cannot reuse local origin consent.');
	\FreeSense\Config\PrivateFile::replace($consentFile,$member['id'] . ':' . $after['node'] . ':managed');
	joinCheck(!\FreeSense\Fleet\NodeTransport::originEnabled($store,$doc,true),'A monitor must never qualify for managed origin access.');
	$files->remove($consentFile);
	joinCheck($files->read($files->pending) !== null,'The journal waits for the settle call.');
	$run('resume');
	joinCheck($files->read($files->pending) === null && $files->read($files->seed) === null && $status->values()['state'] === 'enrolled','Settling retires the journal and the seed.');
	joinRefuses(fn() => $run('join',['invitation'=>$invitation]));

	// Leave, then join again (the retired identity is cleared).
	$run('leave');
	joinCheck($status->values() === ['state'=>'not enrolled'],'Leaving returns to not enrolled.');
	// A page closed between completing and settling shows an enrolled firewall; leaving it must still work.
	$run('join',['invitation'=>$invitation]);
	joinCheck(($run('resume')['settle'] ?? false) === true && $files->read($files->pending) !== null,'The unsettled enrollment keeps its journal.');
	$run('leave');
	joinCheck($status->values() === ['state'=>'not enrolled'] && $files->read($files->pending) === null && $files->read($files->seed) === null,
		'Leaving settles an unfinished enrollment first.');
	$approval = 'pending';
	$result = $run('join',['invitation'=>$link,'join_key'=>$key]);
	joinCheck($result['state'] === 'awaiting approval','A retired identity must not block a new join.');
	$calls = [];
	$run('cancel');
	joinCheck(in_array('POST /fleet/join/abort',$calls,true) && $files->read($files->pending) === null && $status->values()['state'] === 'seed ready',
		'Cancel aborts at the controller and keeps the seed.');
	$ready = $status->values();
	joinCheck($ready['controller'] === 'https://fleet.invalid:8443' && $ready['mode'] === 'attended','Seed-ready status names the controller.');
	$screen = new \FreeSense\Console\FleetScreen($store, $status);
	$choices = ['JOIN','MONITOR'];
	$summary = $screen->run(static function () use (&$choices) { return array_shift($choices); }, static fn() => $key);
	joinCheck(str_contains($summary,'awaiting approval') && !str_contains($summary,$key), 'Physical console join must report the comparison step.');
	$choices = ['CANCEL','CANCEL REQUEST'];
	$screen->run(static function () use (&$choices) { return array_shift($choices); }, static fn() => null);
	joinCheck($files->journal() === null, 'Confirmed physical console cancellation did not abort.');
	// The staged seed (installer or earlier attempt) is used without pasting again, with the key typed.
	$result = $run('join',['join_key'=>$key]);
	joinCheck($result['state'] === 'awaiting approval','A staged seed joins with only the key.');
	$run('cancel');
	$run('check',['invitation'=>$invitation]);
	// Unattended media must opt into automatic enrollment. Cancellation survives the next timer tick.
	$auto = new \FreeSense\Fleet\NodeEnrollment($store, $controller);
	$record = ['version'=>1, 'mode'=>'unattended', 'link'=>$link, 'key'=>$key];
	$files->stage(json_encode($record, JSON_THROW_ON_ERROR));
	$count = count($calls);
	$auto->automatic();
	joinCheck(count($calls) === $count, 'Ordinary unattended media still requires local initiation.');
	$files->stage(json_encode($record + ['auto_join'=>true], JSON_THROW_ON_ERROR));
	$approval = 'pending';
	$fail = false;
	$auto->automatic();
	joinCheck($files->journal() !== null, 'Automatic Factory handoff did not request membership.');
	$auto->cancel();
	$count = count($calls);
	$auto->automatic();
	joinCheck(count($calls) === $count && $files->journal() === null, 'Operator cancellation was overridden.');
	$files->remove($files->seed);
	$offeredRole = 'managed';
	$result = $run('join',['invitation'=>$invitation,'managed'=>true]);
	joinCheck($result['role'] === 'managed','Explicit managed approval must survive the pending receipt.');
	$approval = 'approved';
	$run('resume'); $run('resume');
	$managed = $status->values();
	joinCheck($managed['role'] === 'managed' && !$managed['originManaged'],'Managed enrollment must not enable an external origin.');
	$member = \FreeSense\Fleet\MonitorAccess::membership($store->document());
	$consent = $member['id'] . ':' . $managed['node'];
	\FreeSense\Config\PrivateFile::replace($consentFile,$consent);
	joinCheck(!\FreeSense\Fleet\NodeTransport::originEnabled($store,$store->document(),true),'Existing loopback consent must remain heartbeat-only.');
	\FreeSense\Config\PrivateFile::replace($consentFile,$consent . ':managed');
	joinCheck(\FreeSense\Fleet\NodeTransport::originEnabled($store,$store->document(),true),'Managed loopback consent must bind this node and credential.');
	echo "Join flow: invitation formats, staging, failure rollback, approval, settle, leave and re-join passed.\n";
} finally {
	$entries = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($entries as $entry) $entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	rmdir($dir);
}
