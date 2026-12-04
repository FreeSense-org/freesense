<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Notifications\Severity;
use FreeSense\System\BootEnvironments\AutomaticEnvironments;
use FreeSense\System\BootEnvironments\BootEnvironmentProperties;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\BootEnvironments\BootHealthCheck;
use FreeSense\System\BootEnvironments\ChrootMounts;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageCatalog;
use FreeSense\System\Packages\PackageRepositoryFiles;
use FreeSense\System\Packages\SystemRepositories;
use FreeSense\System\Update\CurlReleaseFetcher;
use FreeSense\System\Update\ReleaseChannel;
use FreeSense\System\Update\ReleaseDevice;
use FreeSense\System\Update\ReleaseFetcher;
use FreeSense\System\Update\ReleaseInstaller;
use FreeSense\System\Update\ReleaseManifest;
use FreeSense\System\Update\ReleaseUpdate;
use FreeSense\System\Update\ReleaseUpdateRunner;
use FreeSense\System\Update\SignatureVerifier;
use FreeSense\System\Update\TrustMetadata;
use FreeSense\System\Update\TrustStore;
use FreeSense\System\Update\UfsConfirmationRequired;
use FreeSense\System\Update\UpdateOutcome;
use FreeSense\System\Update\UpdateRefused;
use FreeSense\System\Update\UpdateState;
use FreeSense\System\Update\UpdateTime;

/*
 * The release updater: Ed25519 verification, trust metadata (root.json), channels and manifests, the check, the boot-environment
 * transaction with a fake bectl, zfs, pkg and mounts, the first-boot decision recorded in the state file, UFS and recovery.
 * Keys are generated here (synthetic); nothing touches the network.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function ruCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** @return array{private:OpenSSLAsymmetricKey,public:string} */
function ruKey(): array {
	$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED25519]);
	$details = openssl_pkey_get_details($key);
	$der = base64_decode((string)preg_replace('/-----[^-]+-----|\s/', '', $details['key']));
	return ['private' => $key, 'public' => base64_encode(substr($der, -32))];
}

function ruSign(string $data, array $key): string {
	openssl_sign($data, $signature, $key['private'], 0);
	return base64_encode($signature) . "\n";
}

function ruJson(array $data): string {
	return json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
}

function ruRemove(string $path): void {
	exec('rm -rf ' . escapeshellarg($path));
}

final class RuFetcher implements ReleaseFetcher {
	/** @var array<string,string> */
	public array $files = [];
	public bool $offline = false;

	public function fetch(string $url, int $limit): string {
		if ($this->offline || !isset($this->files[$url])) {
			throw new UpdateRefused('The update server could not be reached.', UpdateRefused::NETWORK);
		}
		return $this->files[$url];
	}
}

/** bectl and zfs over one in-memory pool: flags N (now), R (reboot), T (once) and the freesense:* properties. */
final class RuFakeBe {
	/** @var list<list<string>> */
	public array $ran = [];
	/** @var array<string,string> */
	public array $flags = ['default' => 'NR'];
	/** @var array<string,array<string,string>> */
	public array $props = [];
	public bool $ufs = false;

	public function __invoke(array $argv, int $max = 0, ?array $environment = null): CommandOutput {
		$this->ran[] = $argv;
		if ($this->ufs) {
			return new CommandOutput(1, '');
		}
		if ($argv[0] === '/sbin/zfs') {
			return match ($argv[1]) {
				'list' => new CommandOutput(0, "tank/ROOT/default\n"),
				'get' => $this->get(),
				'set' => $this->set($argv),
				'inherit' => new CommandOutput(0, ''),
			};
		}
		switch ($argv[1]) {
			case 'list':
				$out = '';
				foreach ($this->flags as $name => $flags) {
					$out .= "$name\t" . ($flags === '' ? '-' : $flags) . "\t" . (str_contains($flags, 'N') ? '/' : '-') . "\t10M\t2026-11-01 10:00\n";
				}
				return new CommandOutput(0, $out);
			case 'create':
				$this->flags[end($argv)] = '';
				return new CommandOutput(0, '');
			case 'destroy':
				unset($this->flags[end($argv)], $this->props[end($argv)]);
				return new CommandOutput(0, '');
			case 'mount':
			case 'umount':
				return new CommandOutput(0, '');
			case 'activate':
				$name = end($argv);
				if ($argv[2] === '-t') {
					$this->flags[$name] .= 'T';
				} else {
					foreach ($this->flags as $each => $flags) {
						$this->flags[$each] = str_replace(['R', 'T'], '', $flags);
					}
					$this->flags[$name] .= 'R';
				}
				return new CommandOutput(0, '');
		}
		throw new RuntimeException('Unexpected bectl call.');
	}

	private function get(): CommandOutput {
		$out = '';
		foreach ($this->props as $name => $values) {
			foreach ($values as $key => $value) {
				$out .= "tank/ROOT/$name\tfreesense:$key\t$value\n";
			}
		}
		return new CommandOutput(0, $out);
	}

	private function set(array $argv): CommandOutput {
		[$key, $value] = explode('=', substr($argv[2], strlen('freesense:')), 2);
		$this->props[substr($argv[3], strlen('tank/ROOT/'))][$key] = $value;
		return new CommandOutput(0, '');
	}
}

$refuses = static function (callable $run, string $reason, string $contains = ''): void {
	try {
		$run();
	} catch (UpdateRefused $error) {
		ruCheck($error->reason === $reason && ($contains === '' || str_contains($error->getMessage(), $contains)), "Expected $reason, got {$error->reason}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a refusal ($reason).");
};

$base = 'https://pkg2.example.test/';
$now = 1795000000;
$verifier = new SignatureVerifier();
$root = ruKey();
$signing = ruKey();
$promote = ruKey();
$stranger = ruKey();

// 1. Signatures: Ed25519 by PHP's openssl extension; key ids; key files; malformed input is simply "not valid".
$message = "hello update\n";
$good = ruSign($message, $signing);
ruCheck($verifier->verify($message, $good, $signing['public']), 'A valid signature verifies.');
ruCheck(!$verifier->verify($message . 'x', $good, $signing['public']), 'A changed message does not verify.');
ruCheck(!$verifier->verify($message, $good, $promote['public']), 'Another key does not verify it.');
$forged = base64_encode(random_bytes(64));
ruCheck(!$verifier->verify($message, $forged, $signing['public']) && !$verifier->verify($message, 'short', $signing['public'])
	&& !$verifier->verify($message, $good, 'not-a-key') && !$verifier->verify($message, '', $signing['public']), 'Forged and malformed input fails.');
$id = $verifier->keyId($signing['public']);
ruCheck(preg_match('/\A[0-9a-f]{16}\z/', (string)$id) === 1 && $id === substr(hash('sha256', base64_decode($signing['public'])), 0, 16)
	&& $verifier->keyId('abc') === null, 'The key id is 16 hex characters of the SHA-256 of the raw key.');
$pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(hex2bin('302a300506032b6570032100') . base64_decode($root['public'])), 64, "\n") . "-----END PUBLIC KEY-----\n";
ruCheck($verifier->keyFromFile($pem) === $root['public'] && $verifier->keyFromFile($root['public'] . "\n") === $root['public']
	&& $verifier->keyFromFile('garbage') === null, 'A key file may hold the PEM or the base64 raw key.');

// 2. Trust metadata.
$trustJson = static function (int $version = 1, ?int $expires = null, array $revoked = [], ?array $roles = null, ?array $keys = null) use ($signing, $promote, $verifier, $now): string {
	return ruJson(['schema' => 'freesense.v2-trust/v1', 'version' => $version, 'expires' => UpdateTime::format($expires ?? $now + 86400 * 180),
		'keys' => $keys ?? [['id' => $verifier->keyId($signing['public']), 'role' => 'signing', 'public' => $signing['public'], 'status' => 'active'],
			['id' => $verifier->keyId($promote['public']), 'role' => 'promote', 'public' => $promote['public'], 'status' => 'active']],
		'revoked' => $revoked, 'channel_roles' => $roles ?? ['test' => ['signing', 'promote'], 'devel' => ['promote'], 'stable' => ['promote']]]);
};
$trust = TrustMetadata::parse($trustJson(), ruSign($trustJson(), $root), $root['public'], $verifier);
ruCheck($trust->version === 1 && !$trust->expired($now) && $trust->expired($now + 86400 * 181) && count($trust->keysFor(['signing'])) === 1
	&& $trust->rolesFor('devel') === ['promote'] && $trust->rolesFor('nope') === [], 'Valid trust metadata is read.');
$refuses(fn() => TrustMetadata::parse($trustJson(), ruSign($trustJson(), $signing), $root['public'], $verifier), UpdateRefused::TRUST);
$refuses(fn() => TrustMetadata::parse($trustJson() . ' ', ruSign($trustJson(), $root), $root['public'], $verifier), UpdateRefused::TRUST);
$revokedJson = $trustJson(2, null, [$verifier->keyId($signing['public'])]);
$revokedTrust = TrustMetadata::parse($revokedJson, ruSign($revokedJson, $root), $root['public'], $verifier);
ruCheck($revokedTrust->trusted($verifier->keyId($signing['public'])) === null && $revokedTrust->keysFor(['signing']) === []
	&& $revokedTrust->trusted($verifier->keyId($promote['public'])) !== null, 'A revoked key is never trusted.');
$mismatch = $trustJson(1, null, [], null, [['id' => '0123456789abcdef', 'role' => 'signing', 'public' => $signing['public'], 'status' => 'active']]);
$refuses(fn() => TrustMetadata::parse($mismatch, ruSign($mismatch, $root), $root['public'], $verifier), UpdateRefused::SCHEMA);
$badRole = $trustJson(1, null, [], ['devel' => ['root']]);
$refuses(fn() => TrustMetadata::parse($badRole, ruSign($badRole, $root), $root['public'], $verifier), UpdateRefused::SCHEMA);

// 3. The trust store: shipped and stored copies, a version that only increases, expiry, an unreachable host.
$work = sys_get_temp_dir() . '/fs20-release-' . bin2hex(random_bytes(6));
mkdir($work . '/keys', 0700, true);
mkdir($work . '/var', 0700);
try {
	file_put_contents($work . '/keys/root.pub', $root['public'] . "\n");
	$put = static function (string $path, string $json) use ($root): void {
		file_put_contents($path, $json);
		file_put_contents($path . '.sig', ruSign($json, $root));
	};
	$put($work . '/keys/root.json', $trustJson(1));
	$fetcher = new RuFetcher();
	$state = new UpdateState($work . '/var/state.json');
	$store = new TrustStore($fetcher, $verifier, $state, $base, $work . '/keys/root.pub', $work . '/keys/root.json', $work . '/var/root.json');
	ruCheck($store->load()->version === 1, 'The shipped copy is used without the network.');
	$publishTrust = static function (string $json) use ($fetcher, $base, $root): void {
		$fetcher->files[$base . 'v2/trust/root.json'] = $json;
		$fetcher->files[$base . 'v2/trust/root.json.sig'] = ruSign($json, $root);
	};
	$fetcher->offline = true;
	ruCheck($store->refresh($now)->version === 1, 'An unreachable host keeps the current copy.');
	$fetcher->offline = false;
	$publishTrust($trustJson(1));
	ruCheck($store->refresh($now)->version === 1 && !is_file($work . '/var/root.json'), 'The same version is not stored again.');
	$publishTrust($trustJson(3, $now + 86400 * 100, [$verifier->keyId($promote['public'])]));
	$renewed = $store->refresh($now);
	ruCheck($renewed->version === 3 && is_file($work . '/var/root.json') && $state->trustVersion() === 3 && $store->load()->version === 3
		&& $store->load()->trusted($verifier->keyId($promote['public'])) === null, 'A higher version replaces the copy, is remembered and revokes keys.');
	$publishTrust($trustJson(2));
	ruCheck($store->refresh($now)->version === 3, 'A lower version from a stale mirror is ignored.');
	$fetcher->files[$base . 'v2/trust/root.json'] = $trustJson(4);
	$fetcher->files[$base . 'v2/trust/root.json.sig'] = ruSign($trustJson(4), $signing);
	$refuses(fn() => $store->refresh($now), UpdateRefused::TRUST);
	$publishTrust($trustJson(5, $now - 10));
	$refuses(fn() => $store->refresh($now), UpdateRefused::EXPIRED);
	unlink($work . '/var/root.json');
	unlink($work . '/var/root.json.sig');
	$refuses(fn() => $store->load(), UpdateRefused::TRUST, 'older than one it accepted');
	file_put_contents($work . '/keys/root.pub', $stranger['public']);
	$refuses(fn() => $store->load(), UpdateRefused::TRUST);
	file_put_contents($work . '/keys/root.pub', $root['public']);
	@unlink($work . '/var/state.json');

	// 4. Channels and manifests.
	$layer = static fn(string $name, string $id): array => ['digest' => hash('sha256', $name . $id), 'url' => $base . "v2/$name/" . hash('sha256', $name . $id) . '/amd64/'];
	$manifestData = static function (string $id, int $created, array $change = []) use ($layer): array {
		return array_replace_recursive(['schema' => 'freesense.v2-release/v1', 'id' => $id, 'created' => UpdateTime::format($created), 'train' => '2.0',
			'base' => $layer('base', $id) + ['abi' => 1, 'version' => '16.snap20261116230050'],
			'system' => $layer('system', $id) + ['version' => '2.0.0', 'requires' => ['base_abi' => [1, 1]], 'platform_abi' => '2.0'],
			'optional' => $layer('optional', $id) + ['requires' => ['platform_abi' => ['2.0', '2.0']]],
			'minimum_updater' => '2.0.0', 'reboot_required' => true, 'security' => false,
			'sources' => ['freebsd_snapshot' => '20261117'], 'changes' => ['Kernel update', 'WebUI fixes']], $change);
	};
	/** Publish release $id and a revision of channel $channel naming it. */
	$publish = static function (string $channel, int $sequence, string $id, int $created, array $options = []) use ($fetcher, $base, $signing, $promote, $manifestData, $now): void {
		$manifest = ruJson($manifestData($id, $created, $options['change'] ?? []));
		$fetcher->files[$base . "v2/releases/$id.json"] = $options['served'] ?? $manifest;
		$fetcher->files[$base . "v2/releases/$id.json.sig"] = ruSign($manifest, $options['manifestKey'] ?? $signing);
		$document = ruJson(['schema' => 'freesense.v2-channel/v2', 'channel' => $options['named'] ?? $channel, 'sequence' => $sequence, 'updated' => UpdateTime::format($now),
			'expires' => UpdateTime::format($options['expires'] ?? $now + 86400 * 30),
			'release' => ['id' => $id, 'manifest' => "v2/releases/$id.json", 'sha256' => $options['sha'] ?? hash('sha256', $manifest)]]);
		$fetcher->files[$base . "v2/channels/$channel.json"] = $document;
		$fetcher->files[$base . "v2/channels/$channel.json.sig"] = ruSign($document, $options['key'] ?? ($channel === 'test' ? $signing : $promote));
	};
	$channels = new ReleaseChannel($fetcher, $verifier, $base);
	$trusted = TrustMetadata::parse($trustJson(), ruSign($trustJson(), $root), $root['public'], $verifier);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now - 86400);
	$release = $channels->read('devel', $trusted, 0, $now);
	ruCheck($release->id() === '2.0.0-dev.20261117.1' && $release->sequence === 5 && $release->manifest->rebootRequired && $release->manifest->changes === ['Kernel update', 'WebUI fixes']
		&& $release->manifest->base->repositoryName() === 'FreeSense-base' && count($release->manifest->layers()) === 3, 'A valid channel and manifest give a release.');
	ruCheck($channels->read('devel', $trusted, 5, $now)->sequence === 5, 'The same sequence is fine.');
	$refuses(fn() => $channels->read('devel', $trusted, 6, $now), UpdateRefused::SEQUENCE);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now + 86400 * 31), UpdateRefused::EXPIRED);
	$refuses(fn() => $channels->read('beta', $trusted, 0, $now), UpdateRefused::SCHEMA);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['key' => $stranger]);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::SIGNATURE);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['key' => $signing]);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::ROLE, 'may not sign');
	$publish('test', 2, '2.0.0-dev.20261117.2', $now, ['key' => $signing]);
	ruCheck($channels->read('test', $trusted, 0, $now)->channel === 'test', 'The signing key may sign the test channel.');
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['key' => $promote]);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['named' => 'stable']);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::SCHEMA);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['served' => ruJson($manifestData('2.0.0-dev.20261117.1', $now, ['changes' => ['tampered']]))]);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::MANIFEST);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['manifestKey' => $promote]);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::SIGNATURE, 'release information');
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['sha' => str_repeat('a', 64)]);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::MANIFEST);
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now, ['change' => ['base' => ['url' => 'http://pkg2.example.test/v2/base/x/amd64/']]]);
	$refuses(fn() => $channels->read('devel', $trusted, 0, $now), UpdateRefused::SCHEMA);
	$revoked = TrustMetadata::parse($revokedJson, ruSign($revokedJson, $root), $root['public'], $verifier);
	$publish('test', 3, '2.0.0-dev.20261117.3', $now, ['key' => $signing]);
	$refuses(fn() => $channels->read('test', $revoked, 0, $now), UpdateRefused::SIGNATURE);
	$unknown = TrustMetadata::parse($trustJson(1, null, [], ['devel' => ['promote']]), ruSign($trustJson(1, null, [], ['devel' => ['promote']]), $root), $root['public'], $verifier);
	$refuses(fn() => $channels->read('test', $unknown, 0, $now), UpdateRefused::ROLE);
	// A rollback is a new revision with a higher sequence naming an older release.
	$publish('devel', 7, '2.0.0-dev.20261110.9', $now - 86400 * 7);
	$rolledBack = $channels->read('devel', $trusted, 5, $now);
	ruCheck($rolledBack->sequence === 7 && $rolledBack->id() === '2.0.0-dev.20261110.9', 'A rollback revision with a higher sequence is accepted.');
	$refuses(fn() => $channels->read('devel', $trusted, 8, $now), UpdateRefused::SEQUENCE);

	// 5. Minimums.
	$manifest = ReleaseManifest::parse(ruJson($manifestData('2.0.0-dev.20261117.1', $now)));
	ruCheck($manifest->refusals('2.0.0') === [] && $manifest->refusals('2.0.1') === [] && $manifest->refusals('1.9.9') === [ReleaseManifest::REFUSE_UPDATER]
		&& $manifest->refusals('0') === [ReleaseManifest::REFUSE_UPDATER], 'An updater older than minimum_updater is refused.');
	$abi = ReleaseManifest::parse(ruJson($manifestData('2.0.0-dev.20261117.1', $now, ['base' => ['abi' => 2], 'optional' => ['requires' => ['platform_abi' => ['2.1', '2.3']]]])));
	ruCheck($abi->refusals('2.0.0') === [ReleaseManifest::REFUSE_BASE_ABI, ReleaseManifest::REFUSE_PLATFORM_ABI], 'Layers that do not fit each other are refused.');
	// pkg does not enforce the ranges (a package requiring a newer FreeSense-base-abi installs anyway), so these refusals are the gate.
	$fit = static fn(array $change): array => ReleaseManifest::parse(ruJson($manifestData('2.0.0-dev.20261117.1', $now, $change)))->refusals('2.0.0');
	ruCheck($fit(['base' => ['abi' => 3], 'system' => ['requires' => ['base_abi' => [2, 4]]]]) === [], 'A base ABI inside the System layer range is accepted.');
	ruCheck($fit(['base' => ['abi' => 1], 'system' => ['requires' => ['base_abi' => [2, 4]]]]) === [ReleaseManifest::REFUSE_BASE_ABI], 'A base ABI below the range is refused.');
	ruCheck($fit(['base' => ['abi' => 5], 'system' => ['requires' => ['base_abi' => [2, 4]]]]) === [ReleaseManifest::REFUSE_BASE_ABI], 'A base ABI above the range is refused.');
	ruCheck($fit(['system' => ['platform_abi' => '2.4'], 'optional' => ['requires' => ['platform_abi' => ['2.0', '2.3']]]]) === [ReleaseManifest::REFUSE_PLATFORM_ABI], 'A platform ABI above the range is refused.');
	ruCheck($fit(['system' => ['platform_abi' => '1.9'], 'optional' => ['requires' => ['platform_abi' => ['2.0', '2.3']]]]) === [ReleaseManifest::REFUSE_PLATFORM_ABI], 'A platform ABI below the range is refused.');
	ruCheck($fit(['system' => ['platform_abi' => '2.10'], 'optional' => ['requires' => ['platform_abi' => ['2.9', '2.10']]]]) === [], 'Platform ABI versions compare as versions, not text.');

	// 6. The check, with the state file.
	$be = new RuFakeBe();
	$device = new ReleaseDevice('2.0.0-dev.20261110.9', '2.0.0');
	$mountRoot = $work . '/mount';
	$repoRoot = $work . '/repos';
	mkdir($repoRoot);
	$ran = [];
	$exit = 0;
	$conf = [];
	$mounts = [];
	$runner = static function (array $argv) use (&$ran, &$exit, &$conf, $mountRoot): int {
		$ran[] = $argv;
		$root = $argv[array_search('-c', $argv, true) + 1] ?? null;
		if ($root !== null && $conf === []) {
			foreach (glob($root . '/usr/local/etc/pkg/repos/*.conf') as $file) {
				$conf[basename($file)] = (string)file_get_contents($file);
			}
		}
		return $exit;
	};
	$clock = static function () use (&$now): int {
		return $now;
	};
	$chrootCommand = static function (array $argv, int $max) use (&$mounts): CommandOutput {
		if ($argv[0] === ChrootMounts::MOUNT) {
			$mounts[end($argv)] = $argv;
		} else {
			unset($mounts[end($argv)]);
		}
		return new CommandOutput(0, '');
	};
	mkdir($work . '/conf');
	$build = static function (RuFetcher $fetcher, ?RuFakeBe $be = null, ?ReleaseDevice $device = null, ?string $reposDirectory = null) use ($verifier, $base, $work, $state, $clock, $runner, $chrootCommand, $mountRoot, $store, $channels): ReleaseUpdate {
		$be ??= new RuFakeBe();
		$service = new BootEnvironmentService($be(...));
		$properties = new BootEnvironmentProperties($be(...));
		return new ReleaseUpdate($store, $channels, $state, $device ?? new ReleaseDevice('2.0.0-dev.20261110.9', '2.0.0'), $service,
			new ReleaseInstaller($service, $properties, new AutomaticEnvironments($service, $properties, $clock),
				new PackageCatalog($be(...), new PackageRepositoryFiles()), $runner, static function (string $line): void {},
				new ChrootMounts($chrootCommand(...), new SystemRepositories($work . '/conf')), $state, $clock, $mountRoot, $reposDirectory ?? ReleaseInstaller::REPOS_DIRECTORY),
			$verifier, $clock);
	};
	$publishTrust($trustJson(1));
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now - 86400);
	$update = $build($fetcher, $be);
	$check = $update->check('devel');
	ruCheck($check->error === null && $check->installable() && $check->offered?->id() === '2.0.0-dev.20261117.1' && $check->rebootRequired() && !$check->security()
		&& !$check->upToDate && $check->current === '2.0.0-dev.20261110.9' && !$check->rollback, 'The check offers the release.');
	ruCheck($state->highestSequence('devel') === 5 && $update->lastCheck()['offered']['id'] === '2.0.0-dev.20261117.1' && $update->lastCheck()['offered']['reboot_required'] === true
		&& $update->lastCheck()['offered']['layers']['system'] === hash('sha256', 'system2.0.0-dev.20261117.1') && $update->lastCheck()['at'] === $now
		&& (fileperms($work . '/var/state.json') & 0777) === 0600, 'The result is recorded in the state file (0600).');
	$publish('devel', 4, '2.0.0-dev.20261101.1', $now - 86400 * 5);
	$older = $update->check('devel');
	ruCheck($older->offered === null && $older->errorCode === UpdateRefused::SEQUENCE && $update->lastCheck()['error'] !== null && $state->highestSequence('devel') === 5,
		'A channel with a lower sequence than the highest seen is refused and recorded.');
	$publish('devel', 5, '2.0.0-dev.20261117.1', $now - 86400);
	$fetcher->offline = true;
	$offline = $update->check('devel');
	ruCheck($offline->errorCode === UpdateRefused::NETWORK && !$offline->installable(), 'An unreachable server is a recorded error, not an exception.');
	$fetcher->offline = false;
	$now += 86400 * 31;
	$expired = $update->check('devel');
	ruCheck($expired->errorCode === UpdateRefused::EXPIRED && $expired->offered === null, 'An expired channel blocks the update.');
	$now = 1795000000;
	$publish('devel', 6, '2.0.0-dev.20261110.9', $now - 86400 * 7);
	$same = $update->check('devel');
	ruCheck($same->upToDate && !$same->installable() && $same->offered?->id() === $device->buildId, 'The release the system runs is "up to date".');
	ruCheck($same->offered?->manifest->rebootRequired === true && !$same->rebootRequired(), 'An up-to-date system is not asked to restart.');
	$old = $build($fetcher, $be, new ReleaseDevice('2.0.0-dev.20261110.9', '1.9.0'));
	$publish('devel', 7, '2.0.0-dev.20261117.1', $now - 86400);
	$tooOld = $old->check('devel');
	ruCheck($tooOld->updaterTooOld && $tooOld->refusals === [ReleaseManifest::REFUSE_UPDATER] && !$tooOld->installable() && $old->lastCheck()['updater_too_old'] === true,
		'A device whose updater is too old is told to update the updater first.');
	$refuses(fn() => $old->apply($tooOld->offered), UpdateRefused::MINIMUM);
	$state->update(function (array $s): array {
		$s['applied'] = ['release' => '2.0.0-dev.20261117.1', 'created' => 1795000000 - 86400, 'at' => 1, 'layers' => []];
		return $s;
	});
	$publish('devel', 8, '2.0.0-dev.20261110.9', $now - 86400 * 7);
	ruCheck($update->check('devel')->upToDate, 'A rollback to the running build is up to date.');
	$publish('devel', 9, '2.0.0-dev.20261108.2', $now - 86400 * 9);
	ruCheck($update->check('devel')->rollback, 'An older release than the last installed one is flagged as a rollback.');
	$publish('devel', 10, '2.0.0-dev.20261117.1', $now - 86400);

	// 7. The runner the policy code uses: status from the state file, check, and the refusal for a system without boot environments.
	$runnerObject = new ReleaseUpdateRunner($update, static fn(): string => 'devel', static fn(): BootEnvironmentSettings => new BootEnvironmentSettings());
	$update->check('devel');
	$status = $runnerObject->check();
	ruCheck($status->offered === '2.0.0-dev.20261117.1' && $status->installable() && $status->rebootRequired && !$status->rebootPending && $status->current === '2.0.0-dev.20261110.9',
		'The runner reports the offered release.');
	$noBoot = new ReleaseUpdateRunner($update, static fn(): string => 'devel', static fn(): BootEnvironmentSettings => new BootEnvironmentSettings(false));
	ruCheck($noBoot->status()->installBlocker === ReleaseUpdate::BOOT_ENVIRONMENTS_OFF && !$noBoot->status()->installable(), 'Boot environments switched off block the install.');
	$fetcher->offline = true;
	try {
		$runnerObject->check();
		throw new RuntimeException('A network failure must throw.');
	} catch (RuntimeException $error) {
		ruCheck(!($error instanceof UpdateRefused) && str_contains($error->getMessage(), 'could not be reached'), 'The runner raises a network failure.');
	}
	$fetcher->offline = false;

	// An answer other than 200 says what is wrong: a missing channel names the channel, anything else is an error of the server.
	$base = 'https://pkg2.example.test/';
	foreach (['test', 'devel', 'stable'] as $name) {
		foreach (['', '.sig'] as $suffix) {
			$missing = CurlReleaseFetcher::refusal($base . "v2/channels/$name.json$suffix", 404);
			ruCheck($missing->getMessage() === "The $name channel has no published release." && $missing->reason === UpdateRefused::NETWORK, "A missing $name channel is named.");
		}
	}
	$file = CurlReleaseFetcher::refusal($base . 'v2/trust/root.json', 404);
	$status = CurlReleaseFetcher::refusal($base . 'v2/channels/devel.json', 503);
	ruCheck($file->getMessage() === 'The update server does not have the file that was asked for.' && $status->getMessage() === 'The update server answered with an error.'
		&& $file->reason === UpdateRefused::NETWORK && $status->reason === UpdateRefused::NETWORK && $status->getMessage() !== 'The update server could not be reached.',
		'A missing file and an error status are told apart from an unreachable server.');

	// 8. apply(): a new boot environment, three repositories, pkg inside the clone, activated for one boot, state trial.
	$release = $update->check('devel')->offered;
	$outcome = $update->apply($release, new BootEnvironmentSettings());
	ruCheck($outcome->status === UpdateOutcome::STAGED && $outcome->release === '2.0.0-dev.20261117.1' && $outcome->kernelChanged && $outcome->rebootNeeded()
		&& str_starts_with((string)$outcome->bootEnvironment, 'update-') && $be->flags[$outcome->bootEnvironment] === 'T' && $be->flags['default'] === 'NR',
		'The release is staged in a new environment for the next boot only; the running one stays the default.');
	ruCheck(in_array(['/sbin/bectl', 'create', '-r', $outcome->bootEnvironment], $be->ran, true)
		&& in_array(['/sbin/bectl', 'activate', '-t', $outcome->bootEnvironment], $be->ran, true)
		&& $be->props[$outcome->bootEnvironment]['health'] === 'pending' && $be->props[$outcome->bootEnvironment]['version'] === '2.0.0-dev.20261117.1'
		&& $be->props[$outcome->bootEnvironment]['rollback'] === 'default', 'bectl create, activate -t, and the pending marks.');
	$directory = $mountRoot . '/' . $outcome->bootEnvironment;
	$repos = fn(string $text): array => [preg_match('/url: "([^"]+)"/', $text, $u) === 1 ? $u[1] : '', preg_match('/priority: (\d+)/', $text, $p) === 1 ? (int)$p[1] : 0,
		str_contains($text, 'signature_type: "pubkey"') && str_contains($text, 'pubkey: "/usr/share/keys/freesense/pkg.pub"')];
	ruCheck(array_keys($conf) === ['FreeSense-base.conf', 'FreeSense-optional.conf', 'FreeSense-system.conf']
		&& $repos($conf['FreeSense-base.conf']) === [rtrim($release->manifest->base->url, '/'), 30, true] && $repos($conf['FreeSense-system.conf']) === [rtrim($release->manifest->system->url, '/'), 20, true]
		&& $repos($conf['FreeSense-optional.conf']) === [rtrim($release->manifest->optional->url, '/'), 10, true]
		&& str_contains($conf['FreeSense-base.conf'], 'FreeSense-base: {') && str_contains($conf['FreeSense-optional.conf'], 'FreeSense-optional: {'),
		'Three repositories: the manifest addresses, one pkg key, distinct names and priorities.');
	ruCheck(!str_contains(implode('', $conf), '/"') && str_ends_with($repos($conf['FreeSense-base.conf'])[0], '/amd64'),
		'The address in the repository file has no trailing slash: pkg adds its own and a double slash is a 404 on the object store.');
	ruCheck(is_dir($directory . '/var/run') && is_dir($directory . '/var/tmp'), 'The clone gets /var/run and /var/tmp for package scripts (ldconfig writes its hints there).');
	ruCheck(file_get_contents($directory . '/etc/version') === '2.0.0-dev.20261117.1' . "
" && !glob($directory . '/etc/.fs-*'),
		'The release id is written to the clone as /etc/version, atomically.');
	$prefix = [PackageCatalog::PKG, '-o', 'REPOS_DIR=' . (new PackageRepositoryFiles())->reposDirectories(false), '-c', $directory];
	ruCheck($ran === [[...$prefix, 'update', '-f'], [...$prefix, 'install', '-y', '-U', 'FreeSense-base-set', 'FreeSense-system-set'], [...$prefix, 'upgrade', '-y', '-U'],
		[...$prefix, 'autoremove', '-y']], 'pkg runs inside the mounted clone (-c), never --rootdir.');
	ruCheck($mounts === [] && $state->read()['trial']['release'] === '2.0.0-dev.20261117.1' && $state->read()['trial']['boot_environment'] === $outcome->bootEnvironment
		&& $state->read()['trial']['layers']['base'] === $release->manifest->base->digest, 'Mounts are taken down and the trial is recorded.');
	$refuses(fn() => $update->apply($release, new BootEnvironmentSettings()), UpdateRefused::STATE, 'waits for a restart');
	$status = $runnerObject->status();
	ruCheck($status->rebootPending && $status->installBlocker === ReleaseUpdate::WAITING, 'The runner shows a release waiting for a restart.');

	// 9. The first boot decides: confirm commits the release; a failing check leaves the trial to the old environment and keeps the reason.
	$name = (string)$outcome->bootEnvironment;
	$be->flags = ['default' => 'R', $name => 'N'];
	$notices = [];
	$reboots = 0;
	$service = new BootEnvironmentService($be(...));
	$properties = new BootEnvironmentProperties($be(...));
	$decide = static function (array $reasons) use ($service, $properties, &$now, &$notices, &$reboots, $state): string {
		return (new BootHealthCheck($service, $properties, static fn(): array => $reasons, static function (int $seconds) use (&$now): void { $now += $seconds; }, static function () use (&$now): int { return $now; },
			static function () use (&$reboots): void { ++$reboots; }, static function (Severity $severity, string $subject, string $body) use (&$notices): void { $notices[] = $subject; },
			20, static function (bool $confirmed, string $environment, string $reason) use ($state, &$now): void {
				$confirmed ? $state->confirmTrial($now, $environment) : $state->failTrial($now, $reason, $environment);
			}))->run(new BootEnvironmentSettings(true, true, 3, 60));
	};
	$failed = $decide(['The packet filter is not enabled with a rule set.']);
	ruCheck($failed === 'rolled-back' && $reboots === 1 && $state->read()['trial'] === null && $state->read()['applied']['at'] === 1
		&& $state->read()['last_failure']['release'] === '2.0.0-dev.20261117.1'
		&& $state->read()['last_failure']['reason'] === 'The packet filter is not enabled with a rule set.' && $be->flags['default'] === 'R'
		&& $be->props[$name]['health'] === 'failed', 'A failing first boot is recorded with its reason and the old environment is activated.');
	$be->flags = ['default' => 'NR'];
	$publish('devel', 11, '2.0.0-dev.20261118.1', $now - 3600);
	$release2 = $update->check('devel')->offered;
	$outcome2 = $update->apply($release2, new BootEnvironmentSettings());
	$name = (string)$outcome2->bootEnvironment;
	$be->flags = ['default' => 'R', $name => 'N'];
	ruCheck($decide([]) === 'confirmed' && $be->flags[$name] === 'NR' && $state->read()['trial'] === null && $state->read()['last_failure'] === null
		&& $state->read()['applied']['release'] === '2.0.0-dev.20261118.1' && $state->read()['applied']['layers']['system'] === $release2->manifest->system->digest,
		'A healthy first boot makes the environment permanent, clears the trial and records the applied release.');
	$state->confirmTrial($now, 'another');
	ruCheck($state->read()['applied']['release'] === '2.0.0-dev.20261118.1', 'A confirmation for another environment changes nothing.');

	// 10. A failing pkg leaves the system unchanged: environment inactive and failed, reason recorded, no trial.
	$be->flags = ['default' => 'NR'];
	$device = new ReleaseDevice('2.0.0-dev.20261118.1', '2.0.0');
	$update = $build($fetcher, $be, $device);
	$publish('devel', 12, '2.0.0-dev.20261119.1', $now);
	$release3 = $update->check('devel')->offered;
	$exit = 1;
	$conf = [];
	try {
		$update->apply($release3, new BootEnvironmentSettings());
		throw new RuntimeException('A failing pkg must raise.');
	} catch (RuntimeException $error) {
		ruCheck(str_contains($error->getMessage(), 'running system is unchanged'), 'A failing pkg is reported as unchanged.');
	}
	$failedName = array_key_last($be->flags);
	ruCheck($be->flags[$failedName] === '' && $be->flags['default'] === 'NR' && $be->props[$failedName]['health'] === 'failed' && $state->read()['trial'] === null
		&& str_contains($state->read()['last_failure']['reason'], 'exit status 1') && $mounts === [], 'A failed installation leaves the new environment inactive and unmounted.');
	$exit = 0;
	$refuses(fn() => $update->apply(new FreeSense\System\Update\Release('devel', 1, $now + 100, 'x', $release3->manifest), new BootEnvironmentSettings()), UpdateRefused::SEQUENCE);
	$refuses(fn() => $update->apply($release3, new BootEnvironmentSettings(false)), UpdateRefused::ZFS, 'turned off');

	// 11. UFS: apply refuses with the one message; the check still works.
	$ufs = new RuFakeBe();
	$ufs->ufs = true;
	$ufsUpdate = $build($fetcher, $ufs, $device);
	$refuses(fn() => $ufsUpdate->apply($release3, new BootEnvironmentSettings()), UpdateRefused::ZFS, 'needs ZFS; use the console recovery or reinstall');
	ruCheck(!$ufsUpdate->hasBootEnvironments() && $ufsUpdate->check('devel')->installable(), 'On UFS the check works and notifies.');
	ruCheck((new ReleaseUpdateRunner($ufsUpdate, static fn(): string => 'devel', static fn(): BootEnvironmentSettings => new BootEnvironmentSettings()))->status()->installBlocker === ReleaseUpdate::UFS_REFUSAL,
		'The runner names the UFS refusal as the install blocker.');

	// 12. Recovery from a manifest file and local directories.
	$ran = [];
	$conf = [];
	$be->flags = ['default' => 'NR'];
	$state->update(function (array $s): array {
		$s['trial'] = null;
		return $s;
	});
	$recoverDir = $work . '/recover';
	foreach (['base', 'system', 'optional'] as $layerName) {
		mkdir($recoverDir . '/' . $layerName, 0700, true);
		file_put_contents($recoverDir . '/' . $layerName . '/packagesite.pkg', 'x');
	}
	$recoverId = '2.0.0-dev.20261120.1';
	$recoverJson = ruJson($manifestData($recoverId, $now));
	file_put_contents($recoverDir . '/manifest.json', $recoverJson);
	file_put_contents($recoverDir . '/manifest.json.sig', ruSign($recoverJson, $signing));
	$recovered = $update->recover($recoverDir . '/manifest.json');
	$local = [realpath($recoverDir . '/base'), realpath($recoverDir . '/system'), realpath($recoverDir . '/optional')];
	ruCheck($recovered->status === UpdateOutcome::STAGED && $recovered->release === $recoverId && $be->flags[$recovered->bootEnvironment] === 'T'
		&& str_contains($conf['FreeSense-system.conf'], 'url: "file://' . $local[1] . '"') && str_contains($conf['FreeSense-optional.conf'], 'priority: 10'),
		'Recovery stages the release from local file repositories.');
	ruCheck($state->highestSequence('devel') === 12, 'Recovery does not touch the channel sequences.');
	ruCheck($state->read()['last_failure'] === null && count($state->read()['failure_history']) === 2
		&& str_contains($state->read()['failure_history'][0]['reason'], 'exit status 1') && $state->read()['failure_history'][0]['release'] === '2.0.0-dev.20261119.1',
		'A new trial moves the earlier failure into the history, so it is not shown as the result of the new one.');
	$state->update(function (array $s): array {
		$s['trial'] = null;
		return $s;
	});
	file_put_contents($recoverDir . '/manifest.json.sig', ruSign($recoverJson, $stranger));
	$refuses(fn() => $update->recover($recoverDir . '/manifest.json'), UpdateRefused::SIGNATURE);
	file_put_contents($recoverDir . '/manifest.json.sig', ruSign($recoverJson, $signing));
	unlink($recoverDir . '/optional/packagesite.pkg');
	$refuses(fn() => $update->recover($recoverDir . '/manifest.json'), UpdateRefused::MANIFEST, 'repository directory');
	file_put_contents($recoverDir . '/optional/packagesite.pkg', 'x');
	$refuses(fn() => $update->recover($recoverDir . '/missing.json'), UpdateRefused::MANIFEST);
	// An expired trust copy does not block an operator-requested recovery.
	$expiredTrust = $trustJson(1, $now - 1000);
	$put($work . '/keys/root.json', $expiredTrust);
	$put($work . '/var/root.json', $expiredTrust);
	ruCheck($build($fetcher, $be, $device)->recover($recoverDir . '/manifest.json')->release === $recoverId, 'An expired trust copy does not block recovery.');
	$put($work . '/keys/root.json', $trustJson(1));
	@unlink($work . '/var/root.json');
	@unlink($work . '/var/root.json.sig');

	// 12b. UFS recovery needs the confirmation, then installs into the running system without a clone.
	$state->update(function (array $s): array {
		$s['trial'] = null;
		return $s;
	});
	$live = $work . '/live-repos';
	mkdir($live);
	file_put_contents($live . '/FreeSense.conf', "FreeSense: {\n\turl: \"file:///old\"\n}\n");
	$inPlace = $build($fetcher, $ufs, $device, $live);
	try {
		$inPlace->recover($recoverDir . '/manifest.json');
		throw new RuntimeException('UFS recovery needs a confirmation.');
	} catch (UfsConfirmationRequired $required) {
		ruCheck(str_contains($required->getMessage(), 'cannot be rolled back'), 'UFS asks for a confirmation.');
	}
	$ran = [];
	$installed = $inPlace->recover($recoverDir . '/manifest.json', [], true);
	ruCheck($installed->status === UpdateOutcome::INSTALLED && $ran[0] === [PackageCatalog::PKG, '-o', 'REPOS_DIR=' . (new PackageRepositoryFiles())->reposDirectories(false), 'update', '-f']
		&& !in_array('-c', $ran[0], true) && !is_file($live . '/FreeSense.conf') && is_file($live . '/FreeSense-system.conf')
		&& $state->read()['applied']['release'] === $recoverId && $state->read()['trial'] === null, 'UFS recovery installs in place, replaces the FreeSense repositories and records the release.');

	// 13. A damaged state file never resets the sequence floor.
	file_put_contents($work . '/var/state.json', '{broken');
	$refuses(fn() => $state->highestSequence('devel'), UpdateRefused::STATE);
	$refuses(fn() => $update->check('devel'), UpdateRefused::STATE);
	echo "ok\n";
} finally {
	ruRemove($work);
}
