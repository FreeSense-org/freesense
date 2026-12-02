<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\System\HaSyncForm;
use FreeSense\Http\System\HaSyncPage;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\CommandOutput;
use FreeSense\System\Ha\HaPeerClient;
use FreeSense\System\Ha\HaPeerFailure;
use FreeSense\System\Ha\HaPeerResponse;
use FreeSense\System\Ha\HaPeerTarget;
use FreeSense\System\Ha\HaPeerTransport;
use FreeSense\System\Ha\HaPolicyGate;
use FreeSense\System\Ha\HaStandbyState;
use FreeSense\System\Ha\HaStandbyWatch;
use FreeSense\System\Ha\HaSyncApplier;
use FreeSense\System\Ha\HaSyncReceiver;
use FreeSense\System\Ha\HaSyncService;
use FreeSense\System\Ha\HaSyncSettings;
use FreeSense\System\Ha\HaSyncStatus;
use FreeSense\System\Ha\PfsyncService;
use FreeSense\System\Ha\SyncPayload;
use FreeSense\System\Ha\SyncSections;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function haCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** Everything of the document except the named top-level sections, as text, to prove an edit left the rest alone. */
function haRest(DOMDocument $d, array $except): string {
	$out = '';
	foreach ($d->documentElement->childNodes as $node) {
		if ($node instanceof DOMElement && !in_array($node->tagName, $except, true)) {
			$out .= $d->saveXML($node);
		}
	}
	return $out;
}

function haSection(DOMDocument $d, string $tag): string {
	$node = (new DOMXPath($d))->query('/freesense/' . $tag)->item(0);
	return $node === null ? '' : $d->saveXML($node);
}

const HA_PASSWORD = 'synthetic-secret-0001';
const HA_CONFIG = '<freesense format="2.0"><system><hostname>fw</hostname><user><name>admin</name><uid>0</uid><password>hash-a</password></user>'
	. '<user><name>alice</name><uid>2000</uid></user><group><name>admins</name><member>0</member></group><nextuid>2001</nextuid><nextgid>2000</nextgid>'
	. '<authserver><refid>s1</refid></authserver></system>'
	. '<interfaces><lan><enable/><if>em0</if></lan><opt1><enable/><if>em1</if></opt1></interfaces>'
	. '<aliases><alias><name>hosts</name></alias><alias><name>nets</name></alias></aliases><firewall><rule action="pass" description="one"/><rule action="block"/></firewall><filter><bypassstaticroutes/></filter>'
	. '<nat><outbound><mode>automatic</mode></outbound></nat><staticroutes><route><network>10.9.0.0/24</network></route></staticroutes><other>keep</other></freesense>';

/** A peer that answers like the real management API, by running the receive command against a second store. */
final class HaFakePeer implements HaPeerTransport {
	/** @var list<array{method:string,path:string,headers:array<string,string>,body:string}> */
	public array $calls = [];
	public string $fingerprint = '';
	public ?HaPeerFailure $fail = null;
	public int $loginStatus = 200;
	public string $refuse = '';
	public ?HaSyncApplier $applier = null;
	public ?HaStandbyWatch $watch = null;
	/** @var list<string> */
	public array $confirmed = [];

	public function __construct(private ConfigurationStore $store) {
		$this->fingerprint = str_repeat('ab', 32);
	}

	public function send(HaPeerTarget $target, string $method, string $path, array $headers, string $body): HaPeerResponse {
		$this->calls[] = ['method' => $method, 'path' => $path, 'headers' => $headers, 'body' => $body, 'target' => $target];
		if ($this->fail !== null) {
			throw $this->fail;
		}
		if ($target->pin !== '' && !hash_equals($target->pin, $this->fingerprint)) {
			throw new HaPeerFailure('pin_mismatch', 'The certificate of the other firewall does not match the saved fingerprint.', $this->fingerprint);
		}
		if ($path === HaPeerClient::LOGIN) {
			$token = 'fsk_' . str_repeat('a', 12) . '_' . str_repeat('B', 43);
			return $this->reply($this->loginStatus, $this->loginStatus === 200 ? ['data' => ['token' => $token]] : ['error' => ['code' => 'unauthorized', 'message' => 'Raw peer text']]);
		}
		if ($path === HaPeerClient::LOGOUT) {
			return $this->reply(200, ['data' => ['revoked' => true]]);
		}
		haCheck(($headers['Authorization'] ?? '') === 'Bearer fsk_' . str_repeat('a', 12) . '_' . str_repeat('B', 43), 'The command carries the session key.');
		if ($path === HaSyncService::CONFIRM_PATH) {
			$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], HaSyncForm::Confirm->schema(), $body);
			$answer = HaSyncForm::Confirm->execute($this->store, $values, static fn() => null, watch: $this->watch);
			$this->confirmed[] = $values['sha'];
			return $this->reply(200, ['data' => $answer]);
		}
		haCheck(($headers['X-FreeSense-Command'] ?? '') === HaSyncService::RECEIVE_COMMAND && $path === HaSyncService::RECEIVE_PATH
			&& $method === 'PUT', 'The command is the registered receive command.');
		if ($this->refuse !== '') {
			return $this->reply(403, ['error' => ['code' => $this->refuse, 'message' => 'Raw peer text']]);
		}
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], HaSyncForm::Apply->schema(), $body);
		try {
			return $this->reply(200, ['data' => HaSyncForm::Apply->execute($this->store, $values, static fn() => null, applier: $this->applier)]);
		} catch (FormError $error) {
			return $this->reply($error->status, ['error' => ['code' => $error->reason, 'message' => $error->getMessage()]]);
		}
	}

	private function reply(int $status, array $json): HaPeerResponse {
		return new HaPeerResponse($status, json_encode($json, JSON_THROW_ON_ERROR), $this->fingerprint);
	}
}

/** A standby firewall: what runs is the digest of the saved firewall sections that were last activated. */
final class HaFakeGate implements HaPolicyGate {
	public string $active;
	public int $activations = 0;

	public function __construct(private ConfigurationStore $store) {
		$this->active = $this->saved();
	}

	private function saved(): string {
		$document = $this->store->document();
		return hash('sha256', implode('', array_map(static fn(string $tag): string => haSection($document, $tag), ['firewall', 'aliases', 'nat'])));
	}

	public function state(): array {
		return ['clean' => $this->saved() === $this->active, 'fingerprint' => $this->saved(), 'active' => $this->active, 'previous' => null];
	}

	public function activate(): array {
		++$this->activations;
		$previous = $this->active;
		$this->active = $this->saved();
		return ['sha' => $this->active, 'previous' => $previous === $this->active ? null : $previous];
	}

	public function rollback(string $sha, string $previous): void {
		$this->active = $previous;
	}
}

final class HaFakeCommand {
	/** @var list<list<string>> */
	public array $ran = [];
	public bool $exists = false;
	public bool $failConfigure = false;

	public function __invoke(array $argv, ?int $max): CommandOutput {
		$this->ran[] = $argv;
		haCheck(in_array($argv[0], [PfsyncService::IFCONFIG, PfsyncService::KLDLOAD], true), 'Only ifconfig and kldload run.');
		if ($argv[0] === PfsyncService::KLDLOAD) {
			return new CommandOutput(0, '');
		}
		if (count($argv) === 2) {
			return new CommandOutput($this->exists ? 0 : 1, '');
		}
		if ($argv[2] === 'create') {
			$this->exists = true;
			return new CommandOutput(0, '');
		}
		return new CommandOutput($this->failConfigure ? 1 : 0, '');
	}
}

$tmp = static function (): string {
	$dir = sys_get_temp_dir() . '/fs20-ha-' . bin2hex(random_bytes(8));
	mkdir($dir, 0700);
	return $dir;
};
$remove = static function (string $path) use (&$remove): void {
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		if (is_dir($file) && !in_array(basename($file), ['.', '..'], true)) {
			$remove($file);
		} elseif (is_file($file)) {
			unlink($file);
		}
	}
	is_dir($path) && rmdir($path);
};
$open = static function (string $dir, string $xml = HA_CONFIG): ConfigurationStore {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($xml);
	return $store;
};
$body = static fn(array $over = []): array => $over + ['pfsyncenabled' => false, 'pfsyncinterface' => '', 'pfhostid' => '', 'pfsyncpeerip' => '',
	'synchronizetoip' => '', 'synctlsinsecure' => false,
	'syncpeerpin' => '', 'username' => '', 'password' => '', 'adminsync' => false, 'synchronizeusers' => false, 'synchronizeauthservers' => false, 'synchronizecerts' => false,
	'synchronizerules' => false, 'synchronizeschedules' => false, 'synchronizealiases' => false, 'synchronizenat' => false, 'synchronizestaticroutes' => false, 'synchronizevirtualip' => false,
	'synchronizedhcpd' => false, 'synchronizednsforwarder' => false, 'synchronizeipsec' => false, 'synchronizeopenvpn' => false, 'synchronizedhcrelay' => false,
	'synchronizekea6' => false, 'synchronizedhcrelay6' => false, 'synchronizewol' => false, 'synchronizetrafficshaper' => false,
	'synchronizetrafficshaperlimiter' => false, 'synchronizecaptiveportal' => false];
$submit = static function (ConfigurationStore $store, HaSyncForm $form, array $values, ?HaSyncService $service = null, ?PfsyncService $pfsync = null,
	?Closure $authorize = null) use ($body): array {
	$fields = $form === HaSyncForm::Save ? $body($values) : $values;
	$decoded = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema($store->document()), json_encode($fields, JSON_THROW_ON_ERROR));
	return $form->execute($store, $decoded, $authorize ?? static fn() => null, $service, $pfsync);
};
$revision = static fn(ConfigurationStore $store): string => HaSyncSettings::draft($store->document())['revision'];
$reject = static function (callable $run, int $status, ?string $field = null, ?string $reason = null): FormError {
	try {
		$run();
	} catch (FormError $error) {
		haCheck($error->status === $status && ($field === null || isset($error->fields[$field])) && ($reason === null || $error->reason === $reason),
			"Unexpected refusal {$error->status} {$error->reason}: {$error->getMessage()}");
		return $error;
	}
	throw new RuntimeException('Expected a refusal.');
};

// 1. Catalogue: the pinned switches, the built ones, and the part layout.
$catalogue = SyncSections::standard();
haCheck(count($catalogue->all()) === 20, 'Twenty pinned switches.');
haCheck(array_keys($catalogue->all())[0] === 'synchronizeusers' && $catalogue->find('synchronizecaptiveportal') !== null, 'Pinned names and order.');
foreach ($catalogue->all() as $section) {
	haCheck($section->parts !== [], "{$section->flag} sends something.");
	foreach ($section->parts as [$parent, $tag]) {
		haCheck(preg_match('/\A[a-z_]{0,16}\z/', $parent) === 1 && preg_match('/\A[a-z_0-9]{1,24}\z/', $tag) === 1, 'Part names are plain element names.');
	}
}

// 2. New shared formats.
haCheck(TextFormat::PfHostIdOrEmpty->accepts('') && TextFormat::PfHostIdOrEmpty->accepts('ff01') && TextFormat::PfHostIdOrEmpty->accepts('ABCDEF01')
	&& !TextFormat::PfHostIdOrEmpty->accepts('0') && !TextFormat::PfHostIdOrEmpty->accepts('00000')
		&& !TextFormat::PfHostIdOrEmpty->accepts('123456789') && !TextFormat::PfHostIdOrEmpty->accepts('xyz'),
		'Host IDs: non-zero hex, 8 digits at most.');
$print = str_repeat('ab', 32);
haCheck(TextFormat::FingerprintOrEmpty->accepts($print) && TextFormat::FingerprintOrEmpty->accepts(implode(':', str_split($print, 2)))
	&& TextFormat::FingerprintOrEmpty->accepts('')
	&& !TextFormat::FingerprintOrEmpty->accepts(substr($print, 2)) && !TextFormat::FingerprintOrEmpty->accepts(str_repeat('zz', 32)), 'Fingerprints: 64 hex digits, optional colons.');
haCheck(TextFormat::Ipv4OrEmpty->accepts('192.0.2.1') && !TextFormat::Ipv4OrEmpty->accepts('2001:db8::1')
	&& TextFormat::IpOrEmpty->accepts('2001:db8::1') && TextFormat::IpOrEmpty->accepts('') && !TextFormat::IpOrEmpty->accepts('host'), 'IP formats.');

$dirs = [];
try {
	// 3. Settings: pinned element names, masked password, rest untouched, validation.
	$dirs[] = $dir = $tmp();
	$store = $open($dir);
	$before = haRest($store->document(), ['hasync']);
	$peerPin = implode(':', str_split(strtoupper($print), 2));
	$saved = $submit($store, HaSyncForm::Save, ['revision' => $revision($store), 'pfsyncenabled' => true, 'pfsyncinterface' => 'opt1',
		'pfhostid' => 'FF01', 'pfsyncpeerip' => '192.0.2.2',
		'synchronizetoip' => '192.0.2.10', 'syncpeerpin' => $peerPin, 'username' => 'sync', 'password' => HA_PASSWORD, 'adminsync' => false, 'synchronizerules' => true,
		'synchronizealiases' => true, 'synchronizeusers' => true], null, new PfsyncService((new HaFakeCommand())(...)));
	$document = $store->document();
	$xml = haSection($document, 'hasync');
	foreach (['pfsyncenabled', 'pfsyncinterface', 'pfhostid', 'pfsyncpeerip', 'synchronizetoip', 'syncpeerpin', 'username', 'password',
		'synchronizerules', 'synchronizealiases', 'synchronizeusers'] as $name) {
		haCheck(str_contains($xml, "<$name"), "The pinned element $name is written.");
	}
	haCheck(str_contains($xml, '<pfhostid>ff01</pfhostid>') && str_contains($xml, '<syncpeerpin>' . $print . '</syncpeerpin>')
		&& !str_contains($xml, 'adminsync') && !str_contains($xml, 'synchronizenat'),
		'The host ID and the fingerprint are normalized; off flags leave no element.');
	haCheck(haRest($document, ['hasync']) === $before, 'Saving leaves every other section byte for byte as it was.');
	$draft = HaSyncSettings::draft($document);
	haCheck(!str_contains(json_encode($draft) . json_encode($saved), HA_PASSWORD) && $draft['passwordSet'] === true
		&& !array_key_exists('password', $draft), 'The password is never part of a view or a receipt.');
	haCheck(str_contains($saved['message'], 'State synchronization runs on em1.'), 'Saving sets up pfsync on the device of the chosen role.');
	// An empty password keeps the saved one; clearing the target removes it.
	$submit($store, HaSyncForm::Save, ['revision' => $revision($store), 'pfsyncenabled' => true, 'pfsyncinterface' => 'opt1', 'pfhostid' => 'ff01', 'pfsyncpeerip' => '192.0.2.2',
		'synchronizetoip' => '192.0.2.10', 'syncpeerpin' => $print, 'username' => 'sync', 'password' => '', 'synchronizerules' => true,
			'synchronizealiases' => true, 'synchronizeusers' => true],
		null, new PfsyncService((new HaFakeCommand())(...)));
	haCheck(HaSyncSettings::read($store->document())->password === HA_PASSWORD, 'An empty password field keeps the stored password.');
	$stale = $revision($store);
	$submit($store, HaSyncForm::Save, ['revision' => $stale, 'synchronizetoip' => '', 'pfsyncenabled' => false], null, new PfsyncService((new HaFakeCommand())(...)));
	$cleared = haSection($store->document(), 'hasync');
	haCheck(!str_contains($cleared, 'password') && !str_contains($cleared, 'username') && !str_contains($cleared, 'synchronizetoip')
		&& !str_contains($cleared, 'synchronizerules'), 'Clearing the target removes the credentials and the switches.');
	$reject(fn() => $submit($store, HaSyncForm::Save, ['revision' => $stale]), 409, null, 'revision_conflict');
	$check = fn(array $over) => fn() => $submit($store, HaSyncForm::Save, ['revision' => $revision($store)] + $over, null, new PfsyncService((new HaFakeCommand())(...)));
	$reject($check(['pfhostid' => '0']), 422, 'pfhostid');
	$reject($check(['pfsyncpeerip' => '2001:db8::1', 'pfsyncenabled' => true, 'pfsyncinterface' => 'opt1']), 422, 'pfsyncpeerip');
	$reject($check(['pfsyncpeerip' => '192.0.2.2']), 422, 'pfsyncpeerip');
	$reject($check(['pfsyncenabled' => true]), 422, 'pfsyncinterface');
	$reject($check(['pfsyncinterface' => 'opt9']), 422, 'pfsyncinterface');
	$reject($check(['synchronizetoip' => 'peer.example']), 422, 'synchronizetoip');
	$reject($check(['synchronizetoip' => '127.0.0.1', 'username' => 'u', 'password' => 'x']), 422, 'synchronizetoip');
	$reject($check(['synchronizetoip' => '192.0.2.10', 'username' => '', 'password' => 'x']), 422, 'username');
	$reject($check(['synchronizetoip' => '192.0.2.10', 'username' => 'u']), 422, 'password');
	$reject($check(['synchronizetoip' => '192.0.2.10', 'username' => 'u', 'password' => 'x', 'synctlsinsecure' => true, 'syncpeerpin' => $print]), 422, 'synctlsinsecure');
	$reject($check(['synchronizetoip' => '', 'username' => 'u']), 422, 'synchronizetoip');
	$reject($check(['syncpeerpin' => 'abcd']), 422, 'syncpeerpin');
	$schema = HaSyncForm::Save->schema($store->document());
	haCheck(array_keys($schema['fields']) === ['revision', 'pfsyncenabled', 'pfsyncinterface', 'pfhostid', 'pfsyncpeerip', 'synchronizetoip',
		'synctlsinsecure', 'syncpeerpin', 'username', 'password', 'adminsync',
		...array_keys($catalogue->all())] && $schema['fields']['pfsyncinterface']['choices'] === ['', 'lan', 'opt1']
			&& $schema['fields']['password']['sensitive'] === true, 'The save schema lists every option; the password is sensitive.');

	// 4. Importer: the pinned hasync section of a 1.2 configuration survives the import.
	$imported = ConfigurationImporter12::import('<?xml version="1.0"?><pfsense><version>23.0</version><hasync><pfsyncenabled>on</pfsyncenabled><pfsyncinterface>lan</pfsyncinterface>'
		. '<synchronizetoip>192.0.2.9</synchronizetoip><username>sync</username><password>x</password><synchronizerules>on</synchronizerules><synchronizeipsec>on</synchronizeipsec></hasync></pfsense>');
	$importedDoc = new DOMDocument();
	$importedDoc->loadXML($imported['xml']);
	$read = HaSyncSettings::read($importedDoc);
	haCheck(in_array('hasync', $imported['report']['imported'], true) && $read->pfsyncEnabled && $read->syncToIp === '192.0.2.9' && $read->sections === ['synchronizerules', 'synchronizeipsec']
		&& str_contains(haSection($importedDoc, 'hasync'), '<synchronizeipsec>on</synchronizeipsec>'), 'A 1.2 hasync section imports with its switches.');

	// 5. SyncPayload: build, strict decode, apply.
	$source = new DOMDocument();
	$source->loadXML(HA_CONFIG);
	$payload = SyncPayload::build($source, ['synchronizerules', 'synchronizealiases', 'synchronizeusers', 'bogus'], false);
	haCheck($payload->flags() === ['synchronizerules', 'synchronizealiases', 'synchronizeusers'], 'Only known switches are sent.');
	$array = $payload->toArray();
	haCheck(!str_contains($array['sections']['synchronizeusers'][0], '<name>admin</name>')
		&& str_contains($array['sections']['synchronizeusers'][0], 'alice'), 'The administrator is not sent unless admin sync is on.');
	$withAdmin = SyncPayload::build($source, ['synchronizeusers'], true)->toArray();
	haCheck(str_contains($withAdmin['sections']['synchronizeusers'][0], '<name>admin</name>'), 'Admin sync sends the administrator.');
	$decodeFails = static function (array $data, string $why): void {
		try {
			SyncPayload::decode($data);
		} catch (InvalidArgumentException) {
			return;
		}
		throw new RuntimeException("The payload is refused: $why");
	};
	$decodeFails(['version' => 2] + $array, 'wrong version');
	$decodeFails($array + ['extra' => 1], 'unknown key');
	$decodeFails(['sections' => ['synchronizeipsec' => []]] + $array, 'no parts');
	$decodeFails(['sections' => ['gateways' => ['<x/>']]] + $array, 'unknown switch');
	$decodeFails(['sections' => ['synchronizerules' => ['<firewall/>', '']]] + $array, 'wrong part count');
	$rulesText = static fn(string $text): array => ['sections' => ['synchronizerules' => [$text, '', '', '', '']]] + $array;
	$decodeFails($rulesText('<aliases/>'), 'element outside the part');
	$decodeFails($rulesText('<firewall a="1"/>'), 'attribute');
	$decodeFails($rulesText('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><firewall>&e;</firewall>'), 'doctype and entity');
	$decodeFails($rulesText('<firewall><!-- c --></firewall>'), 'comment');
	$decodeFails($rulesText('<firewall><?php x ?></firewall>'), 'processing instruction');
	$decodeFails($rulesText('<firewall>'), 'malformed');
	$decodeFails($rulesText(str_repeat('<firewall/>', 200000)), 'too many elements');
	$decodeFails($rulesText('<firewall>' . str_repeat('a', SyncPayload::MAX_BYTES) . '</firewall>'), 'too large');
	$decodeFails(['adminsync' => 'yes'] + $array, 'adminsync type');
	$decodeFails($rulesText('<firewall>' . str_repeat('<a>', 40) . str_repeat('</a>', 40) . '</firewall>'), 'too deep');

	$target = new DOMDocument();
	$target->loadXML(HA_CONFIG . '');
	$targetXml = str_replace('<aliases><alias><name>hosts</name></alias><alias><name>nets</name></alias></aliases>', '<aliases><alias><name>old</name></alias></aliases>', HA_CONFIG);
	$target->loadXML($targetXml);
	$restBefore = haRest($target, ['aliases', 'firewall', 'filter', 'interface_groups', 'schedules', 'system']);
	$applied = SyncPayload::decode($array)->apply($target);
	haCheck($applied === ['synchronizerules', 'synchronizealiases', 'synchronizeusers'], 'Apply reports the switches it applied.');
	haCheck(haSection($target, 'aliases') === haSection($source, 'aliases') && haSection($target, 'firewall') === haSection($source, 'firewall'),
		'The parts are replaced with the sender\'s elements, in order.');
	haCheck(haRest($target, ['aliases', 'firewall', 'filter', 'interface_groups', 'schedules', 'system']) === $restBefore, 'Sections that are not part of a switch are not touched.');
	$system = haSection($target, 'system');
	haCheck(str_contains($system, '<hostname>fw</hostname>') && str_contains($system, 'hash-a') && str_contains($system, 'alice') && str_contains($system, '<authserver>'),
		'Users sync replaces users, keeps the receiver\'s own administrator and every other system child.');
	// The administrator comes from the sender only with admin sync on; a payload that leaves no administrator is refused.
	$hostile = new DOMDocument();
	$hostile->loadXML('<freesense format="2.0"><system><user><name>boss</name><uid>0</uid></user></system></freesense>');
	SyncPayload::decode(SyncPayload::build($source, ['synchronizeusers'], true)->toArray())->apply($hostile);
	haCheck(str_contains(haSection($hostile, 'system'), '<name>admin</name>') && !str_contains(haSection($hostile, 'system'), 'boss'),
		'With admin sync the sender\'s administrator replaces the receiver\'s.');
	$noAdmin = $array;
	$noAdmin['sections']['synchronizeusers'][0] = '<user><name>x</name><uid>5</uid></user>';
	$bare = new DOMDocument();
	$bare->loadXML('<freesense format="2.0"><system><user><name>x</name><uid>5</uid></user></system></freesense>');
	try {
		SyncPayload::decode($noAdmin)->apply($bare);
		throw new RuntimeException('No administrator is refused.');
	} catch (InvalidArgumentException) {
	}

	// 6. Receiver loop guard and the receive command: authorization first, dry run writes nothing.
	$dirs[] = $peerDir = $tmp();
	$peer = $open($peerDir, $targetXml);
	$guarded = $open($tmp(), HA_CONFIG);
	$dirs[] = $guardedDir = $guarded->directory;
	$submit($guarded, HaSyncForm::Save, ['revision' => $revision($guarded), 'synchronizetoip' => '192.0.2.10', 'username' => 'sync',
		'password' => HA_PASSWORD, 'synchronizerules' => true]);
	$reject(fn() => $submit($guarded, HaSyncForm::Apply, ['payload' => json_encode($array), 'dryrun' => false]), 409, null, 'sync_loop');
	$reject(fn() => $submit($peer, HaSyncForm::Apply, ['payload' => '{"version":1', 'dryrun' => false]), 422, null, 'sync_rejected');
	$reject(fn() => $submit($peer, HaSyncForm::Apply, ['payload' =>
		json_encode(['version' => 1, 'adminsync' => false, 'sections' => ['synchronizeipsec' => []]]), 'dryrun' => false]), 422, null,
		'sync_rejected');
	$peerBefore = $peer->read();
	$denied = false;
	try {
		$submit($peer, HaSyncForm::Apply, ['payload' => json_encode($array), 'dryrun' => false], null, null, static function (): void {
			throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		});
	} catch (FormError $error) {
		$denied = $error->status === 403;
	}
	haCheck($denied && $peer->read() === $peerBefore, 'The grant is checked before anything is decoded or written.');
	$dry = $submit($peer, HaSyncForm::Apply, ['payload' => json_encode($array), 'dryrun' => true]);
	haCheck($dry['accepted'] === ['synchronizerules', 'synchronizealiases', 'synchronizeusers'] && $dry['applied'] === []
		&& $peer->read() === $peerBefore, 'A dry run validates and writes nothing.');

	// 7. End to end: Sync now over a fake channel into the peer store; Test connection is a dry run.
	$dirs[] = $senderDir = $tmp();
	$sender = $open($senderDir);
	$transport = new HaFakePeer($peer);
	// The peer applies through fakes: the account transaction records what it ran, every native owner is recorded.
	$applied = [];
	$transport->applier = new HaSyncApplier(static function (callable $receive) use ($peer, &$applied): array {
		$applied[] = 'accounts';
		return $peer->editDocument($receive);
	}, [], $gate = new HaFakeGate($peer), $standby = new HaStandbyState($senderDir . '/ha-standby.json'), null, static fn() => null);
	$transport->watch = new HaStandbyWatch($gate, $standby, static fn() => null);
	$statusFile = $senderDir . '/ha-status.json';
	$clock = 1800000000;
	$service = new HaSyncService(new HaPeerClient($transport), new HaSyncStatus($statusFile), static fn(): int => $clock);
	$submit($sender, HaSyncForm::Save, ['revision' => $revision($sender), 'synchronizetoip' => '192.0.2.10', 'username' => 'sync', 'password' => HA_PASSWORD,
		'synchronizerules' => true, 'synchronizealiases' => true, 'synchronizenat' => true, 'synchronizeusers' => true]);
	$tested = $submit($sender, HaSyncForm::Test, ['revision' => $revision($sender)], $service);
	haCheck($tested['message'] === 'The other firewall accepts the synchronization.' && $tested['trust'] === 'authority' && $tested['fingerprint'] === $transport->fingerprint
		&& $peer->read() === $peerBefore, 'Test connection signs in, asks the peer to validate, and changes nothing there.');
	haCheck(array_column($transport->calls, 'path') === [HaPeerClient::LOGIN, HaSyncService::RECEIVE_PATH, HaPeerClient::LOGOUT], 'Sign in, one command, sign out.');
	$login = $transport->calls[0];
	haCheck($login['headers']['X-FreeSense-Command'] === 'login' && $login['headers']['Origin'] === 'https://192.0.2.10'
		&& $login['target']->port === AdminAccessConfig::listenerPort($sender->document())
		&& json_decode($login['body'], true) === ['username' => 'sync', 'password' => HA_PASSWORD], 'The login goes to the peer address and port with the saved credentials.');
	haCheck(!str_contains($transport->calls[1]['body'], HA_PASSWORD) && !str_contains($transport->calls[1]['body'], 'hash-a'),
		'The command body holds neither the password nor the administrator hash.');
	$synced = $submit($sender, HaSyncForm::Sync, ['revision' => $revision($sender)], $service);
	haCheck($synced['sections'] === ['synchronizeusers', 'synchronizerules', 'synchronizealiases', 'synchronizenat']
		|| count($synced['sections']) === 4, 'Sync now sends the selected sections.');
	haCheck(count($synced['applied']) === 4 && $synced['pending'] === [] && $applied === ['accounts']
		&& $synced['results']['synchronizeusers']['state'] === HaSyncApplier::APPLIED && $synced['results']['synchronizerules']['state'] === HaSyncApplier::APPLIED
		&& $synced['results']['synchronizerules']['message'] === HaSyncApplier::ACTIVATED && $synced['message'] === HaSyncService::SENT
		&& $gate->activations === 1, 'The peer applies users with the accounts, activates the firewall sections once and reports each section.');
	haCheck($transport->confirmed === [$gate->active] && $standby->read()['verify'] === null,
		'The sender reaches the peer again, which keeps the activated policy.');
	haCheck(haSection($peer->document(), 'aliases') === haSection($sender->document(), 'aliases') && haSection($peer->document(), 'nat') === haSection($sender->document(), 'nat')
		&& haSection($peer->document(), 'firewall') === haSection($sender->document(), 'firewall'), 'The peer now holds the sender\'s aliases, NAT and rules.');
	haCheck(str_contains(haSection($peer->document(), 'system'), 'hash-a') && !str_contains(haSection($peer->document(), 'staticroutes'), 'x'),
		'The peer keeps its own administrator.');
	$status = (new HaSyncStatus($statusFile))->read();
	haCheck($status['sync']['ok'] === true && $status['sync']['at'] === $clock && $status['lastSuccess'] === $clock && $status['test']['ok'] === true
		&& $status['fingerprint'] === $transport->fingerprint
		&& !str_contains((string)file_get_contents($statusFile), HA_PASSWORD), 'The status records the last test and sync and never the password.');
	$page = (new HaSyncPage(new HaSyncStatus($statusFile)))->read($sender, $sender->document(), HaSyncForm::PATH)->packet()['body']['data'];
	haCheck($page['status']['lastSuccess'] === $clock && $page['sending'] === true && count($page['sections']) === 20 && $page['synchronizerules'] === true
		&& $page['status']['sync']['results']['synchronizerules']['state'] === HaSyncApplier::APPLIED && array_key_exists('received', $page)
		&& $page['passwordSet'] === true && !str_contains(json_encode($page), HA_PASSWORD)
			&& $page['interfaces'] === [['role' => 'lan', 'device' => 'em0'], ['role' => 'opt1', 'device' => 'em1']],
			'The page read carries values, choices and status, no secret.');
	// Failures map to fixed messages; the status keeps the failure and the fingerprint seen.
	$transport->loginStatus = 401;
	$failure = $reject(fn() => $submit($sender, HaSyncForm::Sync, ['revision' => $revision($sender)], $service), 503, null, 'ha_sync_failed');
	haCheck($failure->getMessage() === 'The other firewall did not accept the user name and password.'
		&& !str_contains($failure->getMessage(), 'Raw peer text'), 'A refused login gives the fixed message, not the peer\'s text.');
	$transport->loginStatus = 200;
	$transport->refuse = 'forbidden';
	$failure = $reject(fn() => $submit($sender, HaSyncForm::Sync, ['revision' => $revision($sender)], $service), 503, null, 'ha_sync_failed');
	haCheck(str_contains($failure->getMessage(), 'HA node sync') && !str_contains($failure->getMessage(), 'Raw peer text'), 'A missing privilege on the peer is explained.');
	$transport->refuse = '';
// A Fleet enrollment's account is the node's own: never sent, and never removed from the receiver.
(static function (): void {
	$member = static fn(string $name, string $mark): string => "<user><name>$name</name><managed>$mark</managed><scope>user</scope></user>";
	$doc = static function (string $users): DOMDocument { $d = new DOMDocument(); $d->loadXML("<freesense><system><user><name>admin</name><uid>0</uid></user>$users</system></freesense>"); return $d; };
	$payload = \FreeSense\System\Ha\SyncPayload::build($doc($member('fleet-controller', 'fleet-monitor-v1') . '<user><name>bob</name><uid>2000</uid></user>'), ['synchronizeusers'], false);
	$target = $doc($member('fleet-controller', 'fleet-managed-v1'));
	$payload->apply($target);
	$xp = new DOMXPath($target);
	if (str_contains($payload->json(), 'fleet-') || $xp->evaluate('string(//user[name="fleet-controller"]/managed)') !== 'fleet-managed-v1'
		|| $xp->query('//user[name="bob"]')->length !== 1) throw new RuntimeException('User synchronization touched a Fleet account.');
})();
	// A rejected certificate and an unreachable address are told apart.
	foreach ([[true, 0, '', 'certificate'], [true, 60, 'Operation timed out', 'unreachable'], [true, 0, 'getaddrinfo failed', 'unreachable'], [false, 0, '', 'unreachable']] as [$checked, $code, $text, $reason]) {
		if (\FreeSense\System\Ha\StreamHaPeerTransport::connectFailure($checked, $code, $text)->reason !== $reason) throw new RuntimeException('Wrong connection failure: ' . $reason);
	}
	$transport->fail = new HaPeerFailure('tls_or_network', 'Could not connect to the other firewall, or its certificate was not accepted.');
	$reject(fn() => $submit($sender, HaSyncForm::Test, ['revision' => $revision($sender)], $service), 503, null, 'ha_sync_failed');
	haCheck((new HaSyncStatus($statusFile))->read()['test']['ok'] === false, 'A failed test is recorded.');
	$transport->fail = null;
	// The peer is not told to trust anything but the pin: a pinned target refuses another certificate.
	$submit($sender, HaSyncForm::Save, ['revision' => $revision($sender), 'synchronizetoip' => '192.0.2.10', 'username' => 'sync', 'password' => '',
		'syncpeerpin' => str_repeat('cd', 32), 'synchronizerules' => true]);
	$pinned = $reject(fn() => $submit($sender, HaSyncForm::Test, ['revision' => $revision($sender)], $service), 503, 'fingerprint', 'ha_sync_failed');
	haCheck($pinned->fields['fingerprint'] === $transport->fingerprint, 'A pin mismatch reports the fingerprint that was presented.');
	haCheck((new HaSyncStatus($statusFile))->read()['test']['trust'] === 'fingerprint', 'The status names how the certificate was checked.');
	$reject(fn() => $submit($sender, HaSyncForm::Test, ['revision' => 'f' . substr($revision($sender), 1)], $service), 409, null, 'revision_conflict');
	// No target, no credentials or no section: refused before any connection.
	$transport->calls = [];
	$dirs[] = $lonelyDir = $tmp();
	$lonely = $open($lonelyDir);
	$reject(fn() => $submit($lonely, HaSyncForm::Sync, ['revision' => $revision($lonely)], $service), 409, null, 'ha_sync_refused');
	$submit($sender, HaSyncForm::Save, ['revision' => $revision($sender), 'synchronizetoip' => '192.0.2.10', 'username' => 'sync', 'password' => '']);
	$reject(fn() => $submit($sender, HaSyncForm::Sync, ['revision' => $revision($sender)], $service), 409, null, 'ha_sync_refused');
	haCheck($transport->calls === [], 'Nothing is sent when sync is not set up.');

	// 8. Transport pieces that need no network.
	$answer = HaPeerResponse::parse("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"a\":1}}", 'ff');
	haCheck($answer->status === 200 && $answer->json() === ['data' => ['a' => 1]] && $answer->fingerprint === 'ff', 'A raw answer is split into status and body.');
	foreach (["garbage", "HTTP/2 200 OK\r\n\r\n"] as $raw) {
		try {
			HaPeerResponse::parse($raw);
			throw new RuntimeException('A malformed answer is refused.');
		} catch (HaPeerFailure) {
		}
	}
	haCheck((new HaPeerTarget('2001:db8::5', 8443, '', false))->authority() === '[2001:db8::5]:8443' && (new HaPeerTarget('192.0.2.1', 443, '', false))->authority() === '192.0.2.1'
		&& (new HaPeerTarget('192.0.2.1', 443, str_repeat('a', 64), false))->trust() === 'fingerprint'
			&& (new HaPeerTarget('192.0.2.1', 443, '', true))->trust() === 'none', 'Targets build their authority and trust label.');
	$authorities = new DOMDocument();
	$authorities->loadXML('<freesense format="2.0"><ca><refid>a</refid><descr>x</descr><crt>'
		. base64_encode("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n") . '</crt><trust/></ca>'
		. '<ca><refid>b</refid><descr>y</descr><crt>' . base64_encode("-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n") . '</crt></ca></freesense>');
	$pem = HaSyncService::trustedAuthorities($authorities);
	haCheck(str_contains($pem, 'AAAA') && !str_contains($pem, 'BBBB'), 'Only certificate authorities marked trust verify the peer.');

	// 9. pfsync: fixed argument vectors, create once, peer or multicast, off again.
	$command = new HaFakeCommand();
	$pf = new PfsyncService($command(...));
	$on = HaSyncSettings::read($store->document());
	$settings = new HaSyncSettings(true, 'opt1', '', '192.0.2.2', '', false, '', '', '', false, []);
	$result = $pf->apply($settings, 'em1');
	haCheck($result['applied'] === true && $command->ran === [[PfsyncService::KLDLOAD, '-n', 'pfsync'], [PfsyncService::IFCONFIG, 'pfsync0'],
		[PfsyncService::IFCONFIG, 'pfsync0', 'create'],
		[PfsyncService::IFCONFIG, 'pfsync0', 'syncdev', 'em1', 'syncpeer', '192.0.2.2', 'up']], 'pfsync is created and bound with a peer.');
	$command->ran = [];
	$pf->apply(new HaSyncSettings(true, 'opt1', '', '', '', false, '', '', '', false, []), 'em1');
	haCheck(end($command->ran) === [PfsyncService::IFCONFIG, 'pfsync0', 'syncdev', 'em1', '-syncpeer', 'up']
		&& !in_array([PfsyncService::IFCONFIG, 'pfsync0', 'create'], $command->ran, true),
		'Without a peer address pfsync uses multicast; an existing interface is not created again.');
	$command->ran = [];
	$off = $pf->apply(new HaSyncSettings(false, '', '', '', '', false, '', '', '', false, []), '');
	haCheck($off['applied'] === true && end($command->ran) === [PfsyncService::IFCONFIG, 'pfsync0', '-syncdev', '-syncpeer', 'down'], 'Turning it off takes the interface down.');
	$command->failConfigure = true;
	haCheck($pf->apply($settings, 'em1')['applied'] === false && $pf->apply($settings, 'em1; reboot')['applied'] === false,
		'A failing command or an odd device name is reported, never executed.');
	haCheck(PfsyncService::differs($on, $settings) && !PfsyncService::differs($on, $on), 'Only pfsync-relevant changes trigger the interface setup.');
	$noCommand = new PfsyncService(static fn(array $argv, ?int $max): CommandOutput => throw new RuntimeException('Cannot start system query.'));
	haCheck($noCommand->apply($settings, 'em1')['applied'] === false, 'A missing ifconfig reads as not applied.');

	// 9b. The receiving applier: owners run after the commit, a failing owner is reported with the fixed message, the account
	// transaction runs only for users, and a refused grant runs nothing.
	$dirs[] = $applyDir = $tmp();
	$applyStore = $open($applyDir, $targetXml);
	$ran = [];
	$owners = [
		'synchronizedhcpd' => static function (ConfigurationStore $store) use (&$ran): string {
			$ran[] = 'dhcpd:' . (str_contains($store->read(), '<dhcpd>') ? 'saved' : 'missing');
			return 'The DHCP server runs with the received settings.';
		},
		'synchronizednsforwarder' => static function () use (&$ran): string {
			$ran[] = 'dns';
			throw new RuntimeException('unbound-checkconf: /var/run/secret path');
		},
		'synchronizestaticroutes' => static function () use (&$ran): string {
			$ran[] = 'routes';
			return 'The static routes and gateways are active.';
		},
	];
	$accounts = 0;
	$applier = new HaSyncApplier(static function (callable $receive) use ($applyStore, &$accounts): array {
		++$accounts;
		return $applyStore->editDocument($receive);
	}, $owners, null, new HaStandbyState($applyDir . '/ha-standby.json'), null, static fn() => null);
	$servicesDoc = new DOMDocument();
	$servicesDoc->loadXML('<freesense format="2.0"><system><user><name>admin</name><uid>0</uid><bcrypt-hash>hash-s</bcrypt-hash></user></system>'
		. '<dhcpd><lan><enable/></lan></dhcpd><unbound><enable/></unbound><staticroutes/><gateways/><ca><refid>c1</refid></ca></freesense>');
	$servicesJson = SyncPayload::build($servicesDoc, ['synchronizedhcpd', 'synchronizednsforwarder', 'synchronizestaticroutes', 'synchronizecerts'], false)->json();
	$guide = new \FreeSense\System\SetupGuide\SetupGuideMarker($applyStore->directory);
	$guide->mark();
	$receipt = $applier->receive($applyStore, new HaSyncReceiver(), $servicesJson, static fn() => null);
	haCheck(!$guide->pending(), 'A node configured by its peer still opens the Setup Guide.');
	haCheck($ran === ['routes', 'dns', 'dhcpd:saved'], 'Each owner runs once, after the commit, in dependency order.');
	haCheck($accounts === 0 && $receipt['results']['synchronizedhcpd'] === ['state' => HaSyncApplier::APPLIED, 'message' => 'The DHCP server runs with the received settings.']
		&& $receipt['results']['synchronizednsforwarder'] === ['state' => HaSyncApplier::FAILED, 'message' => HaSyncApplier::FAILURE]
		&& $receipt['results']['synchronizecerts']['state'] === HaSyncApplier::SAVED && !str_contains(json_encode($receipt), 'unbound-checkconf')
		&& $receipt['pending'] === ['synchronizecerts', 'synchronizednsforwarder'],
			'Applied, failed and saved sections are reported without native diagnostics.');
	$ran = [];
	$before = $applyStore->read();
	try {
		$applier->receive($applyStore, new HaSyncReceiver(), $servicesJson, static function (): void {
			throw new FormError(403, 'forbidden', 'Access changed.');
		});
		throw new RuntimeException('A refused grant must stop the receive.');
	} catch (FormError) {
	}
	haCheck($ran === [] && $accounts === 0 && $applyStore->read() === $before, 'A refused grant saves and applies nothing.');
	$usersJson = SyncPayload::build($servicesDoc, ['synchronizeusers'], true)->json();
	$userReceipt = $applier->receive($applyStore, new HaSyncReceiver(), $usersJson, static fn() => null);
	haCheck($accounts === 1 && $userReceipt['pending'] === [] && $userReceipt['results']['synchronizeusers']['state'] === HaSyncApplier::APPLIED
		&& str_contains($applyStore->read(), 'hash-s'), 'Users are received inside the account transaction.');
	$failingAccounts = new HaSyncApplier(static function (): array {
		throw new RuntimeException('pw failed');
	}, $owners, null, new HaStandbyState($applyDir . '/ha-standby.json'), null, static fn() => null);
	$before = $applyStore->read();
	try {
		$failingAccounts->receive($applyStore, new HaSyncReceiver(), $usersJson, static fn() => null);
		throw new RuntimeException('A failed account apply must fail the receive.');
	} catch (RuntimeException $error) {
		haCheck($error->getMessage() === 'pw failed' && $applyStore->read() === $before, 'A failed account transaction saves nothing.');
	}

	// 10. Registration, grants and the router.
	foreach (HaSyncForm::cases() as $form) {
		haCheck(ManagementRouter::systemCommands()[$form->value] === $form, "{$form->value} is registered with the router.");
	}
	haCheck(HaSyncForm::Apply->permission() === ApiPermission::ApplyHaSync && HaSyncForm::Save->permission() === ApiPermission::EditHaSync
		&& HaSyncForm::Test->path() === '/api/v1/system/high-availability/test'
		&& HaSyncForm::Apply->path() === HaSyncService::RECEIVE_PATH && isset(HaSyncForm::Sync->schema()['confirmation']), 'Paths, grants and the Sync now confirmation.');
	haCheck(ApiPermission::HaSync->permits(['page-system-hasync'], []) && !ApiPermission::HaSync->permits(['system-xmlrpc-ha-sync'], [])
		&& ApiPermission::EditHaSync->permits(['page-system-hasync'], [])
		&& !ApiPermission::EditHaSync->permits(['page-system-hasync', 'user-config-readonly'], []) && ApiPermission::ApplyHaSync->permits(['system-xmlrpc-ha-sync'], [])
		&& !ApiPermission::ApplyHaSync->permits(['page-system-hasync'], []) && !ApiPermission::ApplyHaSync->permits(['system-xmlrpc-ha-sync', 'user-config-readonly'], [])
		&& !ApiPermission::ApplyHaSync->permits(['system-xmlrpc-ha-sync'], ['system.hasync:read']), 'The page grant opens the page and settings; only the sync privilege may receive.');

	$routeDir = $tmp();
	$dirs[] = $routeDir;
	$secret = str_repeat('s', 43);
	$users = ['admin1' => ['page-system-hasync'], 'node' => ['system-xmlrpc-ha-sync'], 'plain' => ['page-system-update-settings']];
	$xml = '<freesense format="2.0"><system>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $grants) {
		$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$routeStore = new ConfigurationStore($routeDir);
	$routeStore->initialize();
	$routeStore->save($xml . '</system><interfaces><lan><enable/><if>em0</if></lan></interfaces><restapi><enable/>' . $keys . '</restapi></freesense>');
	$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $routeDir, '', '', 0);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) {
			$server['HTTP_AUTHORIZATION'] = $bearer($user);
		}
		return $router->dispatch($server)->packet();
	};
	haCheck(ManagementRoute::resolve('/system/high-availability') === ManagementRoute::Shell
		&& ManagementRoute::resolve('/api/v1/system/high-availability') === ManagementRoute::CatalogData
		&& ManagementRoute::resolve('/assets/system/high-availability.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
	haCheck($call('GET', '/api/v1/system/high-availability')['status'] === 401 && $call('GET', '/api/v1/system/high-availability', 'plain')['status'] === 403
		&& $call('GET', '/api/v1/system/high-availability', 'node')['status'] === 403, 'The page read needs the page grant; the sync privilege alone is not enough.');
	$read = $call('GET', '/api/v1/system/high-availability', 'admin1');
	haCheck($read['status'] === 200 && $read['body']['data']['sending'] === false && !isset($read['body']['data']['password']), 'The page read answers for the page grant.');
	$put = static fn(HaSyncForm $form, string $user, string $payload) =>
		$call('PUT', $form->path(), $user, ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1',
		'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string)strlen($payload)]);
	foreach ([HaSyncForm::Save, HaSyncForm::Test, HaSyncForm::Sync] as $form) {
		haCheck($put($form, 'plain', '{}')['status'] === 403 && $put($form, 'node', '{}')['status'] === 403, "{$form->value} answers 403 without the page grant.");
	}
	haCheck($put(HaSyncForm::Apply, 'plain', '{}')['status'] === 403 && $put(HaSyncForm::Apply, 'admin1', '{}')['status'] === 403,
		'The receive command answers 403 without the sync privilege.');
} finally {
	foreach ($dirs as $path) {
		$remove($path);
	}
}
echo "High availability sync checks passed.\n";
