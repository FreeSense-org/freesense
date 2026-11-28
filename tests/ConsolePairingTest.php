<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ConsoleActions;
use FreeSense\Console\ManagementPairing;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}
$dir = sys_get_temp_dir() . '/fs-physical-pairing-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$store = new ConfigurationStore($dir);
$store->initialize();
$store->save('<freesense format="2.0"><interfaces><lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$baseline = hash('sha256', 'existing confirmed PF');
$fp = hash('sha256', 'public certificate');
$calls = [];
$fail = '';
$protectedStops = [];
$wizard = new ManagementPairing($store,
	static function () use (&$calls, &$fail, $baseline): string {
		$calls[] = 'review';
		if ($fail === 'review') {
			throw new RuntimeException();
		}
		return $baseline;
	},
	static function (string $review, ?LanManagement $endpoint) use (&$calls, $store, $baseline): string {
		$calls[] = 'apply';
		check($review === $baseline && ($endpoint === null ? LanManagement::fromDocument($store->document()) === null
			: $endpoint->sameApproval(LanManagement::fromDocument($store->document()))), 'PF apply predates credential update');
		return $review;
	},
	static function (string $verb, string ...$args) use (&$calls, &$fail, $fp, $dir, &$protectedStops): string {
		$calls[] = $verb;
		if ($verb === $fail) {
			throw new RuntimeException();
		}
		if ($verb === 'certificate') {
			check($args === ['192.0.2.1'], 'Certificate requested for another address');
			return $fp;
		}
		if ($verb === 'stop') {
			$competing = fopen("$dir/config.lock", 'ce');
			$protectedStops[] = !flock($competing, LOCK_EX | LOCK_NB);
			fclose($competing);
		}
		check($args === [], 'Unexpected command arguments');
		return '';
	}, static fn(): int => 1700000000);
$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$id = bin2hex(random_bytes(6));
$public = "$id " . hash('sha256', $secret);
$next = bin2hex(random_bytes(6)) . ' ' . hash('sha256', random_bytes(32));
$prompts = [];
$open = static function (array $replies, ?string $hidden = null) use ($wizard, &$prompts, &$calls, $secret): string {
	$prompts = [];
	$calls = [];
	$result = $wizard->open(static function (string $prompt) use (&$prompts, &$replies): ?string {
		$prompts[] = $prompt;
		return array_shift($replies);
	}, static function (string $prompt) use (&$prompts, $hidden): ?string {
		$prompts[] = $prompt;
		return $hidden;
	});
	check($replies === [] && !str_contains(implode("\n", $prompts) . $result, $secret), 'Unexpected prompts or secret echoed');
	return $result;
};
try {
	$before = $store->read();
	$open(['ENABLE', '192.0.2.9', '', 'yes'], $public);
	check($store->read() === $before && $calls === ['review', 'certificate'], 'Weak confirmation caused side effects');
	check(str_contains(end($prompts), $fp) && str_contains(end($prompts), $baseline)
		&& str_contains(end($prompts), '192.0.2.9') && str_contains(end($prompts), '192.0.2.1:443'), 'Incomplete confirmation');
	$open(['ENABLE', '192.0.2.9', '8443'], "fsk_{$id}_$secret");
	check($store->read() === $before, 'Private key accepted on console');
	$fail = 'start';
	check(str_contains($open(['ENABLE', '192.0.2.9', '8443', 'ENABLE LAN HTTPS'], $public), 'RECONCILE')
		&& $calls === ['review', 'certificate', 'apply', 'start'], 'Failed start discarded approval or misordered actions');
	$endpoint = LanManagement::fromDocument($store->document());
	check($endpoint->expires === 1700086400 && $endpoint->port === 8443, 'Unexpected approved lifetime or port');
	$fail = '';
	check(str_contains($open(['RECONCILE', 'RECONCILE LAN HTTPS']), 'ready at https://192.0.2.1:8443/')
		&& $calls === ['review', 'certificate', 'apply', 'start'] && $endpoint->sameApproval(LanManagement::fromDocument($store->document())),
		'Reconcile changed the key or skipped readiness');
	check(str_contains($open(['ROTATE', 'ROTATE LAN HTTPS'], $next), 'rotated') && $calls === ['review', 'certificate']
		&& !$endpoint->sameApproval(LanManagement::fromDocument($store->document())), 'Rotation touched service or retained the key');
	$restart = [];
	$actions = new ConsoleActions(static function (array $cmd) use (&$restart): CommandOutput {
		$restart[] = $cmd;
		return new CommandOutput(0, '');
	}, static fn(string $path): bool => $path === ManagementPairing::SERVICE, store: $store);
	check($actions->available(3) && $actions->available(11), 'Physical menu hides available LAN actions');
	$actions->run(11, 'yes');
	$actions->run(11, 'RESTART GUI');
	check($restart === [[ManagementPairing::SERVICE, 'restart']], 'Paired WebUI restart used the wrong service or confirmation');
	$fail = 'review';
	check(str_contains($open(['DISABLE', 'DISABLE LAN HTTPS']), 'RECONCILE') && $calls === ['review', 'stop']
		&& LanManagement::fromDocument($store->document()) === null, 'Unreviewable PF blocked credential revoke or service shutdown');
	$fail = '';
	check(str_contains($open(['RECONCILE', 'DISABLE LAN HTTPS']), 'Firewall permit removed') && $calls === ['review', 'stop', 'apply'],
		'Could not finish removal after revocation');
	check($protectedStops === [true, true], 'Another physical enrollment can race the service stop');
} finally {
	foreach (glob("$dir/*") as $path) {
		unlink($path);
	}
	rmdir($dir);
}
echo "Physical enrollment, confirmed restart, rotation, service retry and emergency revoke passed.\n";
