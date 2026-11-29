<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Packages\PackageAvailablePage;
use FreeSense\Http\Packages\PackageInstalledPage;
use FreeSense\Http\Packages\PackageInstallForm;
use FreeSense\Http\Packages\PackageInstallPage;
use FreeSense\Http\Packages\PackageRepositoriesPage;
use FreeSense\Http\Packages\PackageRepositoryForm;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageCatalog;
use FreeSense\System\Packages\PackageGuard;
use FreeSense\System\Packages\PackageJob;
use FreeSense\System\Packages\PackageManager;
use FreeSense\System\Packages\PackagePlan;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\System\Packages\PackageRepository;
use FreeSense\System\Packages\PackageRepositoryFiles;
use FreeSense\System\Packages\SystemRepositories;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function pkgCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function pkgRemove(string $path): void {
	foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		if (is_dir($file) && !in_array(basename($file), ['.', '..'], true)) {
			pkgRemove($file);
		} elseif (is_file($file)) {
			unlink($file);
		}
	}
	is_dir($path) && rmdir($path);
}

/** A fake pkg-static and daemon over an in-memory package universe. Records every argument vector. */
final class FakePkg {
	/** @var list<list<string>> */
	public array $ran = [];
	public bool $present = true;
	public string $jobLog = "Updating FreeSense repository catalogue...\nFS-JOB-EXIT 0\n";
	public bool $hold = false;
	public int $daemonExit = 0;
	/** @var list<resource> */
	public array $handles = [];
	/** @var list<string> name|version|repo|comment */
	public array $installed = ['FreeSense-system|2.0.0|FreeSense|The FreeSense system', 'FreeSense-pkg-Avahi|1.0|FreeSense-packages|mDNS responder',
		'FreeSense-pkg-WireGuard|2.0_1|FreeSense-packages|WireGuard tunnels', 'hello|1.0|acme|Say hello'];
	public string $versions =
		"FreeSense-system-2.0.0                 =\nFreeSense-pkg-Avahi-1.0                =   up-to-date\nFreeSense-pkg-Avahi-1.0                <   needs updating (remote has 1.1)\n"
		. "FreeSense-pkg-WireGuard-2.0_1          =\nhello-1.0                              ?   orphaned: x/hello\n";
	/** @var array<string,list<string>> repository => name|version|comment */
	public array $catalogue = [
		'FreeSense' => ['FreeSense-system|2.0.0|The FreeSense system', 'nginx-lite|1.26|Web server'],
		'FreeSense-packages' => ['FreeSense-pkg-Avahi|1.1|mDNS responder', 'FreeSense-pkg-WireGuard|2.0_1|WireGuard tunnels', 'FreeSense-pkg-bind|9.18|DNS server'],
		'acme' => ['hello|1.0|Say hello', 'tool|3.0|A tool', 'FreeSense-evil|1.0|Claims a FreeSense name', 'nginx-lite|9.9|Replaces the web server'],
		'FreeBSD-ports' => ['htop|3.3|Process viewer'],
	];
	/** @var array<string,array{int,string}> dry run key (arguments after the options) => exit code and output */
	public array $plans = [];

	public function __invoke(array $argv, int $max, ?array $environment = null): CommandOutput {
		$this->ran[] = $argv;
		if ($argv[0] === '/usr/local/libexec/freesense-daemon-exec') {
			return $this->daemon($argv);
		}
		pkgCheck($argv[0] === PackageCatalog::PKG && $argv[1] === '-o' && str_starts_with($argv[2], 'REPOS_DIR='), 'Only pkg-static runs, with an explicit REPOS_DIR.');
		pkgCheck($environment === PackageCatalog::ENVIRONMENT, 'pkg runs with the fixed environment.');
		if (!$this->present) {
			throw new RuntimeException('Cannot start system query.');
		}
		$args = array_slice($argv, 3);
		switch ($args[0]) {
			case 'query':
				return new CommandOutput(0, implode("\n", $this->installed) . "\n");
			case 'version':
				pkgCheck($args === ['version', '-v', '-R', '-U'], 'The version comparison uses the catalogues on disk.');
				return new CommandOutput(0, $this->versions);
			case 'rquery':
				pkgCheck($args[1] === '-U' && $args[2] === '-r', 'rquery reads the catalogue on disk and one repository.');
				if (str_starts_with($args[4], 'Name:')) {
					return new CommandOutput(0, "Name: {$args[5]}\nComment: from {$args[3]}\n");
				}
				$out = '';
				foreach ($this->catalogue[$args[3]] ?? [] as $line) {
					$out .= $args[4] === '%n' ? explode('|', $line)[0] . "\n" : $line . "\n";
				}
				return new CommandOutput(0, $out);
			case 'info':
				return new CommandOutput(0, "Name           : {$args[2]}\nDescription    : installed\x07\n");
			default:
				$key = implode(' ', $args);
				[$code, $out] = $this->plans[$key] ?? [1, ''];
				return new CommandOutput($code, $out);
		}
	}

	private function daemon(array $argv): CommandOutput {
		pkgCheck($argv[1] === '/usr/sbin/daemon' && $argv[2] === '-p' && $argv[4] === '-o' && $argv[6] === '/bin/sh' && $argv[7] === '-c'
			&& str_starts_with($argv[8], '"$@"') && str_contains($argv[8], 'package-services/$0') && str_ends_with($argv[8], 'echo "FS-JOB-EXIT $code"')
				&& ($argv[9] === '' || PackageGuard::nameValid($argv[9])) && $argv[10] === PackageCatalog::PKG, 'The job runs the fixed script with pkg as positional parameters.');
		if ($this->daemonExit !== 0) {
			return new CommandOutput($this->daemonExit, '');
		}
		file_put_contents($argv[5], $this->jobLog);
		$pid = fopen($argv[3], 'c');
		if ($this->hold) {
			flock($pid, LOCK_EX | LOCK_NB);
			$this->handles[] = $pid;
		} else {
			fclose($pid);
		}
		return new CommandOutput(0, '');
	}

	public function release(): void {
		foreach ($this->handles as $handle) {
			flock($handle, LOCK_UN);
			fclose($handle);
		}
		$this->handles = [];
	}

	/** @return list<list<string>> */
	public function started(): array {
		return array_values(array_map(static fn(array $argv): array => array_slice($argv, 10),
			array_filter($this->ran, static fn(array $argv): bool => $argv[0] === '/usr/local/libexec/freesense-daemon-exec')));
	}
}

function lastStarted(FakePkg $fake): array {
	$all = $fake->started();
	return $all[count($all) - 1];
}

$refuses = static function (callable $run, string $class, string $contains = ''): void {
	try {
		$run();
	} catch (Throwable $error) {
		pkgCheck($error instanceof $class && ($contains === '' || str_contains($error->getMessage(), $contains)), 'Unexpected refusal ' . $error::class . ': ' . $error->getMessage());
		return;
	}
	throw new RuntimeException('Expected a refusal: ' . $class);
};

// 1. Repository rules.
$fingerprint = str_repeat('ab', 32);
pkgCheck(PackageRepository::nameValid('acme') && PackageRepository::nameValid('my-repo_2') && !PackageRepository::nameValid('a') && !PackageRepository::nameValid('FreeSense')
	&& !PackageRepository::nameValid('freesense-x') && !PackageRepository::nameValid('freebsd2') && !PackageRepository::nameValid('2abc')
		&& !PackageRepository::nameValid('a b'), 'Names: lower case, no reserved prefix.');
pkgCheck(PackageRepository::urlValid('https://pkg.example.org/FreeBSD:16:amd64/latest') && PackageRepository::urlValid('https://10.0.0.5:8443/repo')
	&& PackageRepository::urlValid('https://[2001:db8::1]/r')
	&& !PackageRepository::urlValid('http://pkg.example.org/r') && !PackageRepository::urlValid('file:///repo') && !PackageRepository::urlValid('https://u:p@pkg.example.org/r')
	&& !PackageRepository::urlValid('https://pkg.example.org/r?x=1') && !PackageRepository::urlValid('https://pkg.example.org/r#x')
		&& !PackageRepository::urlValid('https://pkg.example.org/"r')
	&& !PackageRepository::urlValid("https://pkg.example.org/r\n") && !PackageRepository::urlValid('https://')
		&& !PackageRepository::urlValid('https://host:99999/r') && !PackageRepository::urlValid(''),
		'Addresses: https only, no credentials, query or quotes.');
pkgCheck(PackageRepository::fingerprintHex(strtoupper($fingerprint)) === $fingerprint
	&& PackageRepository::fingerprintHex("function: \"sha256\"\nfingerprint: \"$fingerprint\"") === $fingerprint
	&& PackageRepository::fingerprintHex('abc') === null && PackageRepository::fingerprintHex($fingerprint . 'a') === null,
		'A fingerprint is 64 hex digits, alone or as pkg writes it.');
$publicKey = null;
if (function_exists('openssl_pkey_new')) {
	$pair = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
	$publicKey = openssl_pkey_get_details($pair)['key'];
	$private = '';
	openssl_pkey_export($pair, $private);
	pkgCheck(PackageRepository::publicKeyBody($publicKey) !== null
		&& PackageRepository::publicKeyBody(str_replace("\n", '', $publicKey)) === PackageRepository::publicKeyBody($publicKey)
		&& PackageRepository::publicKeyBody($private) === null && PackageRepository::publicKeyBody(
			"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----") === null,
			'A public key survives lost line breaks; a private key or junk is refused.');
}
$valid = ['name' => 'acme', 'descr' => ' Acme tools ', 'url' => 'https://pkg.example.org/repo/', 'signature_type' => 'fingerprints', 'key' => $fingerprint, 'enable' => true];
$one = PackageRepository::fromInput($valid, [], 'a1b2c3d4e5f6');
pkgCheck($one->descr === 'Acme tools' && $one->url === 'https://pkg.example.org/repo' && $one->key === $fingerprint && $one->enable
	&& !$one->ackUnsigned && $one->fingerprint() === $fingerprint, 'A valid repository is normalised.');
foreach ([['name', ['name' => 'FreeSense-x']], ['name', ['name' => 'x']], ['url', ['url' => 'http://pkg.example.org/r']], ['key', ['key' => 'zz']], ['key', ['key' => '']],
	['signature_type', ['signature_type' => 'md5']], ['descr', ['descr' => str_repeat('d', 121)]], ['ack_unsigned', ['signature_type' => 'none', 'key' => '']],
	['key', ['signature_type' => 'pubkey', 'key' => 'not a key']]] as [$field, $change]) {
	try {
		PackageRepository::fromInput($change + $valid, [], 'a1b2c3d4e5f6');
		throw new RuntimeException("Expected a refusal for $field.");
	} catch (InvalidField $error) {
		pkgCheck($error->field === $field, "The refusal names $field, not {$error->field}.");
	}
}
$unsigned = PackageRepository::fromInput(['signature_type' => 'none', 'ack_unsigned' => true, 'key' => ''] + $valid, [], 'a1b2c3d4e5f6');
pkgCheck($unsigned->ackUnsigned && $unsigned->key === '' && $unsigned->fingerprint() === null, 'An acknowledged unsigned repository is stored as such.');
$refuses(fn() => PackageRepository::fromInput($valid, [$one], 'ffffffffffff'), InvalidField::class, 'already exists');
$many = array_map(static fn(int $n): PackageRepository => new PackageRepository(sprintf('%012x', $n), "repo$n", '', 'https://h/r', 'none', '', true, true), range(1, 5));
$refuses(fn() => PackageRepository::fromInput(['name' => 'sixth'] + $valid, $many, 'ffffffffffff'), InvalidField::class, 'At most 5');
$kept = PackageRepository::fromInput(['key' => ''] + $valid, [], $one->id, $one);
pkgCheck($kept->key === $fingerprint, 'A blank key keeps the stored one while the type is unchanged.');
$refuses(fn() => PackageRepository::fromInput(['key' => '', 'signature_type' => 'pubkey'] + $valid, [], $one->id, $one), InvalidField::class);
pkgCheck(PackageRepository::priorities($many) === ['repo1' => 5, 'repo2' => 4, 'repo3' => 3, 'repo4' => 2, 'repo5' => 1],
	'Priorities follow the order, 5 down to 1, never below FreeBSD (0).');

// 2. The configuration section.
$xml = static fn(string $inner): DOMDocument => (function () use ($inner): DOMDocument {
	$document = new DOMDocument();
	$document->preserveWhiteSpace = false;
	$document->loadXML('<freesense format="2.0"><system><hostname>fw</hostname></system>' . $inner . '</freesense>');
	return $document;
})();
$document = $xml('<packagerepos><note>kept</note></packagerepos>');
$repos = new PackageRepositories($document);
$before = $repos->revision();
$a = $repos->save($valid);
$b = $repos->save(['name' => 'beta', 'url' => 'https://pkg.example.org/beta', 'signature_type' => 'none', 'ack_unsigned' => true, 'key' => '', 'enable' => false]);
pkgCheck(array_map(static fn(PackageRepository $r): string => $r->name, $repos->all()) === ['acme', 'beta'] && $repos->revision() !== $before
	&& !$repos->find($b->id)->enable, 'Repositories are added in order.');
$stored = $document->saveXML();
pkgCheck(str_contains($stored, '<keydata>' . $fingerprint . '</keydata>') && str_contains($stored, '<enable/>')
	&& str_contains($stored, '<ack_unsigned/>') && str_contains($stored, '<note>kept</note>')
	&& substr_count($stored, '<enable/>') === 1, 'The pinned element names are written; flags are empty elements; unknown children stay.');
$repos->toggle($b->id);
pkgCheck($repos->find($b->id)->enable, 'Toggle enables a disabled repository.');
$repos->move($b->id, 'up');
pkgCheck(array_column(array_map(static fn(PackageRepository $r): array => ['n' => $r->name], $repos->all()), 'n') === ['beta', 'acme'], 'Move up raises the priority.');
$refuses(fn() => $repos->move($b->id, 'up'), DomainException::class, 'further');
$refuses(fn() => $repos->move('ffffffffffff', 'up'), DomainException::class, 'does not exist');
$repos->setFreebsd(true);
pkgCheck($repos->freebsdEnabled() && str_contains($document->saveXML(), '<freebsd/>'), 'The FreeBSD repository switch is the pinned freebsd element.');
$repos->save(['name' => 'acme2', 'key' => ''] + $valid, $a->id);
pkgCheck($repos->find($a->id)->name === 'acme2' && $repos->find($a->id)->key === $fingerprint, 'Editing keeps the identity and the key.');
$refuses(fn() => $repos->save($valid, 'ffffffffffff'), DomainException::class, 'does not exist');
$refuses(fn() => $repos->save(['name' => 'beta'] + $valid, $a->id), InvalidField::class, 'already exists');
$repos->delete($b->id);
$repos->setFreebsd(false);
pkgCheck(count($repos->all()) === 1 && !$repos->freebsdEnabled() && !str_contains($document->saveXML(), '<freebsd'), 'Delete and the FreeBSD switch remove their elements.');
$refuses(fn() => $repos->delete($b->id), DomainException::class);
$reread =
	new PackageRepositories(
	$xml(
	'<packagerepos><pkgrepo><id>0123456789ab</id><name>old</name><descr/><url>https://x/y</url><signature_type>fingerprints</signature_type><keydata>'
	. $fingerprint . '</keydata><enable/></pkgrepo><pkgrepo><id>bad</id><name>Bad</name></pkgrepo></packagerepos>'));
pkgCheck(count($reread->all()) === 1 && $reread->all()[0]->enable && $reread->all()[0]->key === $fingerprint, 'A pinned 1.2 section is read; an invalid entry is ignored.');

// 3. The files pkg reads.
$root = sys_get_temp_dir() . '/fs20-pkg-' . bin2hex(random_bytes(8));
mkdir($root . '/etc/repos', 0700, true);
mkdir($root . '/cache/acme', 0700, true);
file_put_contents($root . '/cache/acme/db', 'x');
try {
	$files = new PackageRepositoryFiles($root . '/etc', $root . '/cache');
	pkgCheck($files->reposDirectories(false) === '/etc/pkg/,/usr/local/etc/pkg/repos/'
		&& $files->reposDirectories(true) === '/etc/pkg/,/usr/local/etc/pkg/repos/,' . $root . '/etc/custom-repos/',
		'The upgrader directories never include the custom one.');
	$list = [$one, new PackageRepository('0123456789ab', 'beta', '', 'https://h/beta', 'pubkey',
		$publicKey === null ? 'QUJD' : PackageRepository::publicKeyBody($publicKey), false, false)];
	$rendered = $files->render($list, true);
	pkgCheck(array_keys($rendered) === ['custom-repos/acme.conf', 'custom-keys/acme/trusted/acme', 'custom-keys/acme/revoked/.keep',
		'custom-repos/beta.conf', 'custom-keys/beta/pubkey.pem', 'custom-repos/FreeBSD-ports.conf'], 'Every file is rendered.');
	pkgCheck(str_contains($rendered['custom-repos/acme.conf'], 'priority: 5,') && str_contains($rendered['custom-repos/acme.conf'], 'enabled: yes')
		&& str_contains($rendered['custom-repos/acme.conf'], 'signature_type: "fingerprints"')
		&& str_contains($rendered['custom-repos/beta.conf'], 'priority: 4,') && str_contains($rendered['custom-repos/beta.conf'], 'enabled: no')
			&& str_contains($rendered['custom-repos/beta.conf'], 'pubkey: "' . $root . '/etc/custom-keys/beta/pubkey.pem"')
		&& $rendered['custom-repos/FreeBSD-ports.conf'] === "FreeBSD-ports: { enabled: yes, priority: 0 }\n"
			&& $rendered['custom-keys/acme/trusted/acme'] === "function: \"sha256\"\nfingerprint: \"$fingerprint\"\n"
		&& str_contains($rendered['custom-keys/beta/pubkey.pem'], "-----BEGIN PUBLIC KEY-----\n"), 'Priorities, flags, key files and the FreeBSD definition are as pkg reads them.');
	$files->apply($list, true);
	pkgCheck(is_file($root . '/etc/custom-repos/acme.conf') && is_file($root . '/etc/custom-keys/acme/trusted/acme')
		&& !is_dir($root . '/etc/custom-repos.new') && !is_dir($root . '/etc/custom-repos.old'), 'The files are swapped in without leftovers.');
	$files->apply([$one], false);
	pkgCheck(!is_file($root . '/etc/custom-repos/beta.conf') && !is_file($root . '/etc/custom-repos/FreeBSD-ports.conf')
		&& !is_file($root . '/etc/custom-keys/beta/pubkey.pem'), 'A repository that is gone leaves no file.');
	$files->apply([], false);
	pkgCheck(!is_dir($root . '/etc/custom-repos') && !is_dir($root . '/etc/custom-keys'), 'No repositories remove both directories.');
	$files->forgetCatalogue('../etc');
	pkgCheck(is_file($root . '/cache/acme/db'), 'A name that is not a repository name touches nothing.');
	$files->forgetCatalogue('acme');
	pkgCheck(!is_dir($root . '/cache/acme'), 'The cached catalogue of a deleted repository is forgotten.');

	// 4. System repositories from the pkg configuration.
	file_put_contents($root . '/etc/repos/FreeSense.conf',
		"FreeSense: {\n\turl: \"https://pkg.freesense.org/2.0/base\",\n\tsignature_type: \"fingerprints\",\n\tfingerprints: \"/usr/share/keys/freesense\",\n\tpriority: 100,\n\tenabled: yes\n}\n"
		. "FreeSense-packages: { url: \"https://pkg.freesense.org/2.0/packages\", signature_type: \"fingerprints\", priority: 50, enabled: yes }\nFreeBSD: { enabled: no }\nFreeSense-mirror: { url: \"file:///m\", signature_type: \"none\", enabled: no }\n");
	$system = new SystemRepositories($root . '/etc/repos');
	$all = $system->all();
	pkgCheck(array_column($all, 'name') === ['FreeSense', 'FreeSense-packages', 'FreeSense-mirror']
		&& $all[0]['url'] === 'https://pkg.freesense.org/2.0/base' && $all[0]['signed'] && $all[0]['priority'] === 100
		&& !$all[2]['signed'] && !$all[2]['enabled'] && $system->names() === ['FreeSense', 'FreeSense-packages']
			&& (new SystemRepositories($root . '/none'))->all() === [], 'Only FreeSense repositories count as system repositories.');

	// 5. pkg's plans and the guard.
	$plan =
		PackagePlan::parse(
		"Updating FreeSense repository catalogue...\nThe following 2 package(s) will be affected (of 0 checked):\n\nNew packages to be INSTALLED:\n\ttool: 3.0 [acme]\n\tlibtool: 1.0 [acme]\n\n"
		. "Installed packages to be UPGRADED:\n\tFreeSense-pkg-Avahi: 1.0 -> 1.1 [FreeSense-packages]\n\nInstalled packages to be REMOVED:\n\told\n\tother: 1.0\n\nNumber of packages to be installed: 2\n");
	pkgCheck(count($plan->new) === 2 && $plan->new[0] === ['name' => 'tool', 'version' => '3.0', 'repository' => 'acme']
		&& $plan->changed[0]['name'] === 'FreeSense-pkg-Avahi' && $plan->removed === ['old', 'other'], 'pkg\'s plan is parsed.');
	$guard = new PackageGuard();
	pkgCheck($guard->installRefusals(new PackagePlan([['name' => 'tool', 'version' => '3', 'repository' => 'acme']]), ['acme'],
		['nginx-lite']) === [], 'A plain addition from a custom repository is fine.');
	pkgCheck(count($guard->installRefusals($plan, ['acme'], [])) === 3 && $guard->installRefusals($plan, ['acme'], [], ['FreeSense-pkg-Avahi']) !== []
		&& str_contains(implode(' ', $guard->installRefusals(new PackagePlan(
		[['name' => 'FreeSense-evil', 'version' => '1', 'repository' => 'acme']]), ['acme'], [])), 'reserved')
		&& str_contains(implode(' ', $guard->installRefusals(new PackagePlan([['name' => 'nginx-lite', 'version' => '1', 'repository' => 'acme']]),
			['acme'], ['nginx-lite'])), 'cannot come from another'), 'A custom plan may not change, remove or take a FreeSense name.');
	pkgCheck($guard->installRefusals(new PackagePlan([], [['name' => 'hello', 'detail' => '1 -> 2', 'repository' => 'acme']]), ['acme'], [],
		['hello']) === [], 'An explicit update may change that package from its own repository.');
	$origin = ['FreeSense-system' => 'FreeSense', 'FreeSense-pkg-Avahi' => 'FreeSense-packages', 'hello' => 'acme', 'lib' => 'acme'];
	pkgCheck($guard->removalRefusals('hello', new PackagePlan([], [], ['hello']), $origin, ['acme']) === []
		&& $guard->removalRefusals('FreeSense-pkg-Avahi', new PackagePlan([], [], ['FreeSense-pkg-Avahi']), $origin, ['acme']) === []
		&& $guard->removalRefusals('FreeSense-system', new PackagePlan(), $origin, ['acme']) !== []
			&& $guard->removalRefusals('ghost', new PackagePlan(), $origin, ['acme']) === ['ghost is not installed.']
		&& str_contains(implode(' ', $guard->removalRefusals('hello', new PackagePlan([], [], ['hello', 'FreeSense-system']), $origin, ['acme'])),
			'also remove FreeSense-system'), 'Only optional and custom packages can be removed, and nothing FreeSense depends on goes with them.');

	// 6. The catalogue over a fake pkg.
	$fake = new FakePkg();
	$catalog = new PackageCatalog($fake(...), $files);
	$rows = $catalog->installed();
	$by = array_column($rows, null, 'name');
	pkgCheck(count($rows) === 4 && $rows[0]['name'] === 'FreeSense-pkg-Avahi' && $by['FreeSense-pkg-Avahi']['status'] === 'update' && $by['FreeSense-pkg-Avahi']['available'] === '1.1'
		&& $by['FreeSense-pkg-WireGuard']['status'] === 'current' && $by['FreeSense-pkg-WireGuard']['version'] === '2.0_1' && $by['hello']['status'] === 'not_in_repository'
		&& $by['FreeSense-system']['comment'] === 'The FreeSense system', 'Installed packages carry pkg\'s own comparison.');
	pkgCheck(str_contains(implode(' ', $fake->ran[0]), 'REPOS_DIR=/etc/pkg/,/usr/local/etc/pkg/repos/,' . $root . '/etc/custom-repos/'),
		'Queries see the custom repositories explicitly.');
	$fake->present = false;
	$refuses(fn() => $catalog->installed(), RuntimeException::class);
	$fake->present = true;
	$installedMap = array_map(static fn(array $row): array => ['version' => $row['version'], 'status' => $row['status']], $by);
	$offered = $catalog->available(['FreeSense-packages', 'acme'], $installedMap);
	$states = array_column($offered, 'state', 'name');
	pkgCheck($states['FreeSense-pkg-Avahi'] === 'update' && $states['FreeSense-pkg-WireGuard'] === 'installed'
		&& $states['FreeSense-pkg-bind'] === 'available' && $states['tool'] === 'available' && $states['hello'] === 'installed'
		&& $offered[0]['name'] === 'FreeSense-evil', 'Available packages are compared with the installed ones, sorted by name.');
	pkgCheck($catalog->systemNames(['FreeSense']) === ['FreeSense-system', 'nginx-lite'], 'System names come from the system repositories only.');
	$lastRun = $fake->ran[count($fake->ran) - 1];
	pkgCheck($lastRun[2] === 'REPOS_DIR=/etc/pkg/,/usr/local/etc/pkg/repos/', 'That query does not see the custom directory.');
	pkgCheck(!str_contains($catalog->info('hello', null), "\x07") && str_contains($catalog->info('tool', 'acme'), 'Name: tool'), 'Information is stripped of control characters.');

	// 7. The manager: review and start.
	$config = new PackageRepositories($xml(''));
	$config->save($valid);
	$jobDir = $root . '/jobs';
	$fake = new FakePkg();
	$fake->plans['install -n -r acme tool'] = [0, "New packages to be INSTALLED:\n\ttool: 3.0 [acme]\n"];
	$fake->plans['install -n -r acme FreeSense-evil'] = [0, "New packages to be INSTALLED:\n\tFreeSense-evil: 1.0 [acme]\n"];
	$fake->plans['install -n -r acme nginx-lite'] = [0, "New packages to be INSTALLED:\n\tnginx-lite: 9.9 [acme]\n"];
	$fake->plans['install -n -r acme broken'] = [1, ''];
	$fake->plans['install -n -r FreeSense-packages FreeSense-pkg-bind'] = [0, "New packages to be INSTALLED:\n\tFreeSense-pkg-bind: 9.18 [FreeSense-packages]\n"];
	$fake->plans['install -n -r acme hello'] = [0, ''];
	$fake->plans['upgrade -n -r FreeSense-packages FreeSense-pkg-Avahi'] = [0, "Installed packages to be UPGRADED:\n\tFreeSense-pkg-Avahi: 1.0 -> 1.1 [FreeSense-packages]\n"];
	$fake->plans['install -f -n -r FreeSense-packages FreeSense-pkg-WireGuard'] =
		[0, "Installed packages to be REINSTALLED:\n\tFreeSense-pkg-WireGuard: 2.0_1 [FreeSense-packages]\n"];
	$fake->plans['install -f -n -r acme hello'] = [0, "Installed packages to be REINSTALLED:\n\thello: 1.0 [acme]\n"];
	$fake->plans['delete -n FreeSense-pkg-Avahi'] = [0, "Installed packages to be REMOVED:\n\tFreeSense-pkg-Avahi: 1.0\n"];
	$fake->plans['delete -n hello'] = [0, "Installed packages to be REMOVED:\n\thello: 1.0\n"];
	$fake->plans['delete -n FreeSense-system'] = [0, "Installed packages to be REMOVED:\n\tFreeSense-system: 2.0.0\n"];
	$fake->plans['delete -n lib'] = [0, "Installed packages to be REMOVED:\n\tlib: 1.0\n\tFreeSense-system: 2.0.0\n"];
	$fake->installed[] = 'lib|1.0|acme|A library';
	$manager = new PackageManager(new PackageCatalog($fake(...), $files), new PackageJob($fake(...), $jobDir), new SystemRepositories($root . '/etc/repos'), $files);
	pkgCheck($manager->sources($config) === ['FreeSense', 'FreeSense-packages', 'acme'], 'Sources: system repositories, then enabled custom ones.');
	$review = $manager->review('install', 'tool', 'acme', $config);
	pkgCheck($review['ok'] && $review['plan']['new'][0]['name'] === 'tool'
		&& $review['argv'] === [PackageCatalog::PKG, '-o', 'REPOS_DIR=/etc/pkg/,/usr/local/etc/pkg/repos/,' . $root . '/etc/custom-repos/', 'install',
		'-y', '-r', 'acme', 'tool'], 'An install from a custom repository is reviewed and built as an argument vector.');
	$review = $manager->review('install', 'FreeSense-pkg-bind', 'FreeSense-packages', $config);
	pkgCheck($review['ok'] && str_contains($review['argv'][2], 'REPOS_DIR=/etc/pkg/,/usr/local/etc/pkg/repos/')
		&& !str_contains($review['argv'][2], 'custom-repos'), 'A FreeSense install does not see custom repositories.');
	pkgCheck(!$manager->review('install', 'FreeSense-evil', 'acme', $config)['ok']
		&& !$manager->review('install', 'nginx-lite', 'acme', $config)['ok'] && !$manager->review('install', 'broken', 'acme', $config)['ok']
		, 'A reserved name, a FreeSense name and a failing plan are refused.');
	$refuses(fn() => $manager->review('install', 'hello', 'acme', $config), DomainException::class, 'already installed');
	$refuses(fn() => $manager->review('install', 'tool', 'unknown', $config), InvalidField::class, 'configured');
	$refuses(fn() => $manager->review('install', 'tool', '', $config), InvalidField::class);
	$refuses(fn() => $manager->review('install', 'tool; rm -rf /', 'acme', $config), InvalidField::class, 'Invalid package name');
	$refuses(fn() => $manager->review('install', '-fy', 'acme', $config), InvalidField::class);
	$refuses(fn() => $manager->review('destroy', 'tool', 'acme', $config), InvalidField::class, 'Unknown');
	$disabled = new PackageRepositories($xml(''));
	$disabled->save(['enable' => false] + $valid);
	$refuses(fn() => $manager->review('install', 'tool', 'acme', $disabled), InvalidField::class, 'enabled');
	$refuses(fn() => $manager->review('install', 'htop', 'FreeBSD-ports', $config), InvalidField::class, 'enabled');
	$withFreebsd = new PackageRepositories($xml(''));
	$withFreebsd->setFreebsd(true);
	$fake->plans['install -n -r FreeBSD-ports htop'] = [0, "New packages to be INSTALLED:\n\thtop: 3.3 [FreeBSD-ports]\n"];
	pkgCheck($manager->review('install', 'htop', 'FreeBSD-ports', $withFreebsd)['ok'], 'The FreeBSD repository is a source once enabled.');
	pkgCheck($manager->review('upgrade', 'FreeSense-pkg-Avahi', '', $config)['argv'][3] === 'upgrade'
		&& $manager->review('upgrade', 'FreeSense-pkg-Avahi', '', $config)['repository'] === 'FreeSense-packages',
		'An update uses the repository the package came from.');
	pkgCheck(array_slice($manager->review('reinstall', 'hello', '', $config)['argv'], 3) === ['install', '-f', '-y', '-r', 'acme', 'hello'],
		'A reinstall forces the install from the package\'s own repository.');
	$refuses(fn() => $manager->review('reinstall', 'FreeSense-system', '', $config), DomainException::class, 'System Update');
	$refuses(fn() => $manager->review('upgrade', 'FreeSense-system', '', $config), DomainException::class, 'System Update');
	$refuses(fn() => $manager->review('upgrade', 'ghost', '', $config), DomainException::class, 'not installed');
	pkgCheck($manager->review('remove', 'hello', '', $config)['ok'] && $manager->review('remove', 'FreeSense-pkg-Avahi', '', $config)['ok']
		&& !$manager->review('remove', 'FreeSense-system', '', $config)['ok']
		&& !$manager->review('remove', 'lib', '', $config)['ok'], 'Removal: optional and custom packages only, and not when it would take system packages along.');
	pkgCheck(array_slice($manager->review('remove', 'hello', '', $config)['argv'], 3) === ['delete', '-y', 'hello'], 'Removal runs delete -y with the name as one argument.');

	// pkg marks dependencies, and exits 1 from a dry run that has something to do.
	$marked = PackagePlan::parse("New packages to be INSTALLED:
	qemu-guest-agent: 11.1.3_1 [FreeSense-optional] (required by FreeSense-pkg-x)
");
	pkgCheck($marked->new === [['name' => 'qemu-guest-agent', 'version' => '11.1.3_1', 'repository' => 'FreeSense-optional']], 'A dependency keeps its repository.');
	$fake->plans['install -n -r FreeSense-packages FreeSense-pkg-bind'] = [1, "New packages to be INSTALLED:
	FreeSense-pkg-bind: 9.18 [FreeSense-packages]
"];
	pkgCheck($manager->review('install', 'FreeSense-pkg-bind', 'FreeSense-packages', $config)['ok'], 'A dry run with a plan and exit status 1 is accepted.');
	$fake->plans['install -n -r FreeSense-packages FreeSense-pkg-bind'] = [1, "pkg: No packages available to install
"];
	pkgCheck(!$manager->review('install', 'FreeSense-pkg-bind', 'FreeSense-packages', $config)['ok'], 'A failed dry run is refused.');

	// An Optional Package never takes System packages with it, new or at an update; its own programs may change.
	$fake->plans['install -n -r FreeSense-packages FreeSense-pkg-bind'] = [1, "New packages to be INSTALLED:\n\tFreeSense-pkg-bind: 9.18 [FreeSense-packages]\n\n"
		. "Installed packages to be UPGRADED:\n\tFreeSense-system: 2.0.0 -> 2.0.1 [FreeSense]\n"];
	$upgrades = $manager->review('install', 'FreeSense-pkg-bind', 'FreeSense-packages', $config);
	pkgCheck(!$upgrades['ok'] && str_contains(implode(' ', $upgrades['reasons']), 'part of the FreeSense system'), 'An install upgraded the System: ' . json_encode($upgrades));
	$guard = new PackageGuard();
	$change = PackagePlan::parse("Installed packages to be UPGRADED:\n\topenssl: 1 -> 2 [FreeSense]\n\tqemu-guest-agent: 1 -> 2 [FreeSense-optional]\n"
		. "\tFreeSense-pkg-x: 1 -> 2 [FreeSense-packages]\n\thello: 1 -> 2 [acme]\n");
	pkgCheck(count($change->changed) === 4 && $guard->systemChanges($change, ['openssl' => '', 'qemu-guest-agent' => 'FreeSense-optional',
		'FreeSense-pkg-x' => 'FreeSense-packages', 'hello' => 'acme']) === ['It would change openssl, which is part of the FreeSense system. Update the system first.'],
		'Which changes belong to the System: ' . json_encode($guard->systemChanges($change, [])));

	// The programs installed for an Optional Package go with it: only automatic dependencies of its own repository that nothing else needs.
	$orphaned = new PackageCatalog(static function (array $argv): CommandOutput {
		return new CommandOutput(0, $argv[5] === '%n|%a|%R'
			? "FreeSense-pkg-x|0|FreeSense-optional
daemon|1|FreeSense-optional
lib|1|FreeSense-optional
shared|1|FreeSense-optional
"
				. "kept|0|FreeSense-optional
php86|1|FreeSense
FreeSense-pkg-y|0|FreeSense-optional
"
			: "FreeSense-pkg-x|daemon
FreeSense-pkg-x|shared
FreeSense-pkg-x|kept
FreeSense-pkg-x|php86
daemon|lib
FreeSense-pkg-y|shared
");
	}, new PackageRepositoryFiles());
	pkgCheck(!PackageGuard::optional('FreeSense-pkg-bootstrap') && PackageGuard::optional('FreeSense-pkg-x'), 'The pkg bootstrap of the base system is not optional.');
	pkgCheck($orphaned->orphans('FreeSense-pkg-x') === ['daemon', 'lib'], 'Shared, explicitly installed and System dependencies stay.');
	pkgCheck((new PackageGuard())->removalRefusals('FreeSense-pkg-x', new PackagePlan(removed: ['FreeSense-pkg-x', 'daemon']),
		['FreeSense-pkg-x' => 'FreeSense-optional', 'daemon' => 'FreeSense-optional'], [], ['daemon']) === [], 'Orphans may go with their package.');
	$ranBefore = count($fake->started());
	foreach ([['install', 'FreeSense-evil', 'acme'], ['remove', 'FreeSense-system', ''], ['install', 'tool', 'ghost']] as [$operation, $name, $repository]) {
		try {
			$manager->start($operation, $name, $repository, $config);
			throw new RuntimeException('Expected a refusal.');
		} catch (DomainException|InvalidField) {
		}
	}
	pkgCheck(count($fake->started()) === $ranBefore, 'A refused operation starts nothing.');

	// 8. The job.
	$id = $manager->start('install', 'tool', 'acme', $config);
	pkgCheck(preg_match('/\A[a-f0-9]{12}\z/', $id) === 1 && lastStarted($fake)[3] === 'install'
		&& lastStarted($fake)[count(lastStarted($fake)) - 1] === 'tool', 'The job runs pkg with its argument vector.');
	$status = $manager->job()->status();
	pkgCheck($status['state'] === 'succeeded' && $status['exitCode'] === 0 && $status['job']['package'] === 'tool'
		&& $status['job']['operation'] === 'install' && $status['job']['repository'] === 'acme', 'A finished job reports its result.');
	$chunk = $manager->job()->log(0);
	pkgCheck(str_contains($chunk['text'], 'Updating FreeSense repository catalogue') && str_contains($chunk['text'], 'exit status 0')
		&& !str_contains($chunk['text'], 'FS-JOB-EXIT') && $chunk['offset'] === $chunk['size'],
		'The log chunk hides the marker and reaches the end.');
	pkgCheck($manager->job()->log($chunk['size'] + 100)['text'] === '' && $manager->job()->log(-5)['offset'] > 0, 'An offset past the end or below zero is clamped.');
	$fake->jobLog = "a\rb\x1b[31mred\n\0bad\nFS-JOB-EXIT 1\n";
	$fake->hold = true;
	$manager->start('remove', 'hello', '', $config);
	$running = $manager->job()->status();
	pkgCheck($running['state'] === 'running' && $running['exitCode'] === null && $running['job']['operation'] === 'remove', 'A job whose child still holds its lock is running.');
	pkgCheck(!str_contains($manager->job()->log(0)['text'], "\x1b") && str_contains($manager->job()->log(0)['text'], "a\nb[31mred\nbad"),
		'Control characters never reach the browser.');
	$started = count($fake->started());
	$refuses(fn() => $manager->start('install', 'tool', 'acme', $config), DomainException::class, 'still running');
	$refuses(fn() => $manager->refresh('', $config), DomainException::class, 'still running');
	pkgCheck(count($fake->started()) === $started, 'One job at a time: the second start runs nothing.');
	$fake->release();
	$fake->hold = false;
	$done = $manager->job()->status();
	pkgCheck($done['state'] === 'failed' && $done['exitCode'] === 1, 'A finished job with a non-zero status failed.');
	file_put_contents($jobDir . '/job.log', "partial output\n");
	pkgCheck($manager->job()->status()['state'] === 'interrupted', 'A job that ended without its marker was interrupted.');
	// A service of the package that does not start is reported beside pkg's own success; only the lines right before the exit count.
	file_put_contents($jobDir . '/job.log', "installed\nFS-JOB-SERVICE-FAILED alpha\nFS-JOB-SERVICE-FAILED beta_2\nFS-JOB-EXIT 0\n");
	$partly = $manager->job()->status();
	pkgCheck($partly['state'] === 'service_failed' && $partly['exitCode'] === 0 && $partly['services'] === ['alpha', 'beta_2'],
		'A package whose service did not start is not reported as a plain success.');
	pkgCheck(str_contains($manager->job()->log(0)['text'], 'service did not start: alpha') && !str_contains($manager->job()->log(0)['text'], 'FS-JOB'),
		'The log names the service in words.');
	file_put_contents($jobDir . '/job.log', "FS-JOB-SERVICE-FAILED forged\nmore output\nFS-JOB-EXIT 0\n");
	pkgCheck($manager->job()->status()['state'] === 'succeeded', 'A marker in the output of the package is not a result.');

	// The job script itself, with a stand-in for service(8): running, started, disabled, failing and missing services.
	if (is_executable('/bin/sh')) {
		$bench = $root . '/script';
		mkdir($bench . '/lists', 0700, true);
		mkdir($bench . '/rc.d', 0700);
		foreach (['running', 'starts', 'off', 'broken'] as $name) {
			touch($bench . '/rc.d/' . $name);
		}
		file_put_contents($bench . '/service', "#!/bin/sh\ncase \"\$1:\$2\" in\nrunning:status|starts:start|broken:enabled) exit 0 ;;\nesac\nexit 1\n");
		chmod($bench . '/service', 0700);
		file_put_contents($bench . '/lists/FreeSense-pkg-x', "running\nstarts\noff\nbroken\nmissing\n");
		$script = str_replace(['/usr/sbin/service', '/usr/local/share/FreeSense/package-services/', '/usr/local/etc/rc.d/', '/etc/rc.d/'],
			[$bench . '/service', $bench . '/lists/', $bench . '/rc.d/', $bench . '/rc.d/'], (new ReflectionClass(PackageJob::class))->getConstant('SCRIPT'));
		$run = static function (string $package, string $program) use ($script): string {
			$process = proc_open(['/bin/sh', '-c', $script, $package, $program], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
			$out = stream_get_contents($pipes[1]);
			stream_get_contents($pipes[2]);
			proc_close($process);
			return $out;
		};
		pkgCheck($run('FreeSense-pkg-x', 'true') === "FS-JOB-SERVICE-FAILED broken\nFS-JOB-SERVICE-FAILED missing\nFS-JOB-EXIT 0\n",
			'Only a service that is not disabled and does not start is reported: ' . $run('FreeSense-pkg-x', 'true'));
		pkgCheck($run('FreeSense-pkg-x', 'false') === "FS-JOB-EXIT 1\n", 'A failed pkg run starts nothing.');
	}

	$fake->daemonExit = 1;
	$refuses(fn() => $manager->start('install', 'tool', 'acme', $config), RuntimeException::class, 'could not be started');
	$fake->daemonExit = 0;
	$fake->jobLog = "FS-JOB-EXIT 0\n";
	$manager->refresh('acme', $config);
	pkgCheck(array_slice(lastStarted($fake), 1) === ['-o', 'REPOS_DIR=/etc/pkg/,/usr/local/etc/pkg/repos/,' . $root . '/etc/custom-repos/', 'update',
		'-f', '-r', 'acme'] && $manager->job()->status()['job']['operation'] === 'refresh', 'A refresh updates one repository.');
	$manager->refresh('FreeSense', $config);
	pkgCheck(!str_contains(lastStarted($fake)[2], 'custom-repos'), 'A FreeSense refresh does not read the custom directory.');
	$manager->refresh('', $config);
	pkgCheck(lastStarted($fake)[3] === 'update' && !in_array('-r', lastStarted($fake), true), 'Without a name every repository is refreshed.');
	$refuses(fn() => $manager->refresh('ghost', $config), InvalidField::class);
	$refuses(fn() => (new PackageJob($fake(...), $jobDir))->start(['relative'], ['operation' => 'x', 'package' => '', 'repository' => '']), InvalidArgumentException::class);
	pkgCheck((new PackageJob($fake(...), $root . '/fresh'))->status() === ['state' => 'idle', 'job' => null, 'exitCode' => null, 'services' => []]
		&& (new PackageJob($fake(...), $root . '/fresh'))->log(0)['text'] === '', 'No job yet reads as idle.');

	// 9. Commands against a store.
	$dir = $root . '/store';
	mkdir($dir, 0700);
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces><wan><if>em0</if></wan></interfaces></freesense>');
	$fake = new FakePkg();
	$fake->plans['install -n -r acme tool'] = [0, "New packages to be INSTALLED:\n\ttool: 3.0 [acme]\n"];
	$jobs = $root . '/store-jobs';
	$files = new PackageRepositoryFiles($root . '/store-etc', $root . '/store-cache');
	$manager = new PackageManager(new PackageCatalog($fake(...), $files), new PackageJob($fake(...), $jobs), new SystemRepositories($root . '/etc/repos'), $files);
	$submit = static function (PackageRepositoryForm|PackageInstallForm $form, array $body, ?Closure $authorize = null) use ($store, $manager): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, $authorize ?? static fn() => null, $manager);
	};
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			pkgCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$state = static fn(): array => (new PackageRepositoriesPage($manager))->read($store, $store->document(), PackageRepositoryForm::PATH)->packet()['body']['data'];
	$data = $state();
	pkgCheck($data['custom'] === [] && $data['max'] === 5 && $data['freebsd']['enabled'] === false && count($data['system']) === 3
		&& $data['system'][0]['descr'] === 'FreeSense system' && $data['job']['state'] === 'idle',
		'The reader starts empty and lists the system repositories.');
	$saved = $submit(PackageRepositoryForm::Save, ['revision' => $data['revision'], 'id' => '', 'name' => 'acme', 'descr' => 'Acme',
		'url' => 'https://pkg.example.org/r', 'signature_type' => 'fingerprints', 'key' => $fingerprint, 'enable' => true]);
	pkgCheck($saved['message'] === 'acme saved.' && $saved['revision'] !== $data['revision'] && !array_key_exists('forget', $saved)
		&& is_file($root . '/store-etc/custom-repos/acme.conf') && is_file($root . '/store-etc/custom-keys/acme/trusted/acme'),
		'Saving writes the configuration and the pkg files.');
	$data = $state();
	pkgCheck(count($data['custom']) === 1 && $data['custom'][0]['fingerprint'] === $fingerprint && $data['custom'][0]['priority'] === 5
		&& !str_contains(json_encode($data), '"key"') && $store->document()->getElementsByTagName('if')->item(0)->textContent === 'em0',
		'The reader shows the fingerprint, never the key, and other sections are untouched.');
	$id = $data['custom'][0]['id'];
	$reject(fn() => $submit(PackageRepositoryForm::Save, ['revision' => str_repeat('0', 64), 'id' => '', 'name' => 'beta', 'url' => 'https://h/r',
		'signature_type' => 'none', 'ack_unsigned' => true]), 409);
	$reject(fn() => $submit(PackageRepositoryForm::Save, ['revision' => $data['revision'], 'id' => '', 'name' => 'FreeSense-x',
		'url' => 'https://h/r', 'signature_type' => 'none', 'ack_unsigned' => true]), 422, 'name');
	$reject(fn() => $submit(PackageRepositoryForm::Save, ['revision' => $data['revision'], 'id' => '', 'name' => 'beta', 'url' => 'http://h/r',
		'signature_type' => 'none', 'ack_unsigned' => true]), 422, 'url');
	$reject(fn() => $submit(PackageRepositoryForm::Save, ['revision' => $data['revision'], 'id' => '', 'name' => 'beta', 'url' => 'https://h/r',
		'signature_type' => 'none']), 422, 'ack_unsigned');
	$reject(fn() => $submit(PackageRepositoryForm::Save, ['revision' => $data['revision'], 'id' => '', 'name' => 'beta', 'url' => 'https://h/r',
		'signature_type' => 'fingerprints', 'key' => 'nope']), 422, 'key');
	$reject(fn() => $submit(PackageRepositoryForm::Toggle, ['revision' => $data['revision'], 'id' => 'ffffffffffff']), 409);
	$submit(PackageRepositoryForm::Save, ['revision' => $data['revision'], 'id' => '', 'name' => 'beta', 'url' => 'https://h/beta',
		'signature_type' => 'none', 'ack_unsigned' => true, 'enable' => true]);
	$data = $state();
	pkgCheck(count($data['custom']) === 2 && $data['custom'][1]['signatureType'] === 'none' && $data['custom'][1]['fingerprint'] === null,
		'A second repository is added unsigned with its acknowledgement.');
	$moved = $submit(PackageRepositoryForm::Move, ['revision' => $data['revision'], 'id' => $data['custom'][1]['id'], 'direction' => 'up']);
	pkgCheck($state()['custom'][0]['name'] === 'beta' && str_contains(file_get_contents($root . '/store-etc/custom-repos/beta.conf'), 'priority: 5,')
		&& $moved['message'] === 'The repository order changed.', 'Moving a repository re-renders the priorities.');
	$submit(PackageRepositoryForm::Toggle, ['revision' => $moved['revision'], 'id' => $id]);
	pkgCheck(!$state()['custom'][1]['enabled'] && str_contains(file_get_contents($root . '/store-etc/custom-repos/acme.conf'), 'enabled: no'),
		'Toggling disables the repository in the pkg file.');
	$free = $submit(PackageRepositoryForm::Freebsd, ['revision' => $state()['revision'], 'enable' => true]);
	pkgCheck(is_file($root . '/store-etc/custom-repos/FreeBSD-ports.conf') && $state()['freebsd']['enabled'], 'The FreeBSD switch writes its definition.');
	mkdir($root . '/store-cache/beta', 0700, true);
	file_put_contents($root . '/store-cache/beta/db', 'x');
	$deleted = $submit(PackageRepositoryForm::Delete, ['revision' => $free['revision'], 'id' => $state()['custom'][0]['id']]);
	pkgCheck($deleted['message'] === 'beta deleted.' && !is_file($root . '/store-etc/custom-repos/beta.conf') && !is_dir($root . '/store-cache/beta')
		&& count($state()['custom']) === 1, 'Delete removes the files and the cached catalogue.');
	$again = $state();
	$submit(PackageRepositoryForm::Toggle, ['revision' => $again['revision'], 'id' => $again['custom'][0]['id']]);
	pkgCheck($state()['custom'][0]['enabled'] && str_contains(file_get_contents($root . '/store-etc/custom-repos/acme.conf'), 'enabled: yes'), 'Toggling again enables it.');
	pkgCheck(PackageRepositoryForm::Delete->schema()['confirmation'] !== '' && !isset(PackageRepositoryForm::Save->schema()['confirmation']), 'Delete asks for confirmation.');
	$changes = count($fake->started());
	$reject(fn() => $submit(PackageRepositoryForm::Refresh, ['repository' => 'acme'], static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	$reject(fn() => $submit(PackageRepositoryForm::Save, ['revision' => $state()['revision'], 'id' => '', 'name' => 'gamma', 'url' => 'https://h/g',
		'signature_type' => 'none', 'ack_unsigned' => true], static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	pkgCheck(count($fake->started()) === $changes && count($state()['custom']) === 1, 'A refused grant changes nothing and runs nothing.');
	$fake->jobLog = "FS-JOB-EXIT 0\n";
	$refresh = $submit(PackageRepositoryForm::Refresh, ['repository' => ''])['job'];
	pkgCheck(preg_match('/\A[a-f0-9]{12}\z/', $refresh) === 1 && $state()['job']['job']['operation'] === 'refresh', 'Refresh starts the job.');
	$reject(fn() => $submit(PackageRepositoryForm::Refresh, ['repository' => 'ghost']), 422, 'repository');
	$store->editDocument(static function (DOMDocument $document): void { (new PackageRepositories($document))->setFreebsd(false); });
	$start = $submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'tool', 'repository' => 'acme']);
	pkgCheck($start['message'] === 'The package operation started.' && lastStarted($fake)[count(lastStarted($fake)) - 1] === 'tool', 'The start command runs the reviewed operation.');
	$reject(fn() => $submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'x y', 'repository' => 'acme']), 422, 'name');
	$reject(fn() => $submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'tool', 'repository' => 'ghost']), 422, 'repository');
	$fake->hold = true;
	$fake->plans['install -n -r acme other'] = [0, "New packages to be INSTALLED:\n\tother: 1 [acme]\n"];
	$submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'other', 'repository' => 'acme']);
	$reject(fn() => $submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'tool', 'repository' => 'acme']), 409);
	$fake->release();
	$fake->present = false;
	$reject(fn() => $submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'tool', 'repository' => 'acme']), 409);
	$fake->present = true;
	foreach ([...PackageRepositoryForm::cases(), ...PackageInstallForm::cases()] as $form) {
		pkgCheck($form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0]
			&& str_starts_with($form->path(), '/api/v1/system/packages/') && $form->schema()['method'] === 'PUT'
			&& ManagementRouter::systemCommands()[$form->value] === $form, "{$form->value} is registered under its page.");
	}
	pkgCheck(PackageInstallForm::Start->permission() === ApiPermission::EditPackageInstall
		&& PackageRepositoryForm::Save->permission() === ApiPermission::EditPackageRepositories, 'Writes need the write grants.');

	// 10. The page readers.
	$fake->hold = false;
	$fake->jobLog = "FS-JOB-EXIT 0\n";
	$fake->plans['upgrade -n -r FreeSense-packages FreeSense-pkg-Avahi'] = [0, "Installed packages to be UPGRADED:\n\tFreeSense-pkg-Avahi: 1.0 -> 1.1 [FreeSense-packages]\n"];
	$registrations = $root . '/prefix/share/FreeSense/web-packages';
	mkdir($registrations, 0700, true);
	$installedData = (new PackageInstalledPage($manager, $root . '/prefix'))->read($store, $store->document(), PackageInstalledPage::PATH)->packet()['body']['data'];
	$kinds = array_column($installedData['rows'], 'kind', 'name');
	$rowsBy = array_column($installedData['rows'], null, 'name');
	pkgCheck($installedData['available'] === true && $kinds === ['FreeSense-pkg-Avahi' => 'optional', 'FreeSense-pkg-WireGuard' => 'optional',
		'FreeSense-system' => 'system', 'hello' => 'custom']
		&& $rowsBy['FreeSense-pkg-Avahi']['canUpgrade'] === true && $rowsBy['FreeSense-pkg-WireGuard']['canUpgrade'] === false
			&& $rowsBy['FreeSense-system']['canRemove'] === false && $rowsBy['FreeSense-system']['canReinstall'] === false
		&& $rowsBy['hello']['canRemove'] === true && $rowsBy['hello']['canReinstall'] === false && $rowsBy['FreeSense-pkg-Avahi']['manage'] === null,
			'Installed rows say what each package is and what may be done.');
	$fake->present = false;
	pkgCheck((new PackageInstalledPage($manager))->read($store, $store->document(), PackageInstalledPage::PATH)
		->packet()['body']['data']['available'] === false, 'Without pkg the page reads as unavailable.');
	$fake->present = true;
	pkgCheck((new PackageInstalledPage($manager))->read($store, $store->document(), '/other')->packet()['status'] === 404, 'The reader serves its path only.');
	$info = (new PackageInstalledPage($manager))->read($store, $store->document(), PackageInstalledPage::PATH, ['info' => 'hello'])->packet();
	pkgCheck($info['status'] === 200 && str_contains($info['body']['data']['text'], 'installed')
		&& (new PackageInstalledPage($manager))->read($store, $store->document(), PackageInstalledPage::PATH, ['info' => 'a b'])
		->packet()['status'] === 422, 'Package information is read for a valid name only.');
	$available = new PackageAvailablePage($manager);
	$page = $available->read($store, $store->document(), PackageAvailablePage::PATH)->packet()['body']['data'];
	pkgCheck($page['available'] && $page['repositories'] === ['FreeSense', 'FreeSense-packages', 'acme'] && $page['total'] === 9
		&& $page['counts'] === ['all' => 9, 'installed' => 4, 'updates' => 1], 'The catalogue spans the enabled repositories.');
	$page = $available->read($store, $store->document(), PackageAvailablePage::PATH, ['repository' => 'acme', 'q' => 'TOOL'])->packet()['body']['data'];
	pkgCheck($page['total'] === 1 && $page['rows'][0]['name'] === 'tool' && $page['rows'][0]['state'] === 'available' && $page['counts']['all'] === 4,
		'Search is case-insensitive and scoped to a repository; counts cover the repository.');
	$page = $available->read($store, $store->document(), PackageAvailablePage::PATH, ['state' => 'update'])->packet()['body']['data'];
	pkgCheck($page['total'] === 1 && $page['rows'][0]['name'] === 'FreeSense-pkg-Avahi', 'The state filter finds updates.');
	$big = new FakePkg();
	$big->catalogue = ['FreeSense-packages' => array_map(static fn(int $n): string => sprintf('pkg%04d|1|Package %d', $n, $n), range(1, 120))];
	$bigManager = new PackageManager(new PackageCatalog($big(...), $files), new PackageJob($big(...), $jobs), new SystemRepositories($root . '/etc/repos'), $files);
	$paged = (new PackageAvailablePage($bigManager))->read($store, $store->document(), PackageAvailablePage::PATH,
		['page' => '3', 'repository' => 'FreeSense-packages'])->packet()['body']['data'];
	pkgCheck($paged['total'] === 120 && $paged['pages'] === 3 && count($paged['rows']) === 20 && $paged['page'] === 3 && $paged['rows'][0]['name'] === 'pkg0101'
		&& (new PackageAvailablePage($bigManager))->read($store, $store->document(), PackageAvailablePage::PATH, ['page' => '99'])
			->packet()['body']['data']['page'] === 3, 'Only one page of a large catalogue is returned; a page past the end is clamped.');
	pkgCheck($available->read($store, $store->document(), PackageAvailablePage::PATH, ['repository' => 'ghost'])->packet()['status'] === 422, 'An unknown repository is refused.');
	$fake->present = false;
	pkgCheck($available->read($store, $store->document(), PackageAvailablePage::PATH)->packet()['body']['data']['available'] === false,
		'Without pkg the catalogue reads as unavailable.');
	$fake->present = true;
	$installPage = new PackageInstallPage($manager);
	$read = $installPage->read($store, $store->document(), PackageInstallForm::PATH,
		['operation' => 'upgrade', 'name' => 'FreeSense-pkg-Avahi', 'repository' => ''])->packet()['body']['data'];
	pkgCheck($read['review']['ok'] === true && $read['review']['plan']['changed'][0]['name'] === 'FreeSense-pkg-Avahi'
		&& !array_key_exists('argv', $read['review']) && $read['status']['state'] === 'succeeded',
		'The Install page reviews an operation without exposing the command.');
	$read = $installPage->read($store, $store->document(), PackageInstallForm::PATH, ['operation' => 'remove', 'name' => 'FreeSense-system'])->packet()['body']['data'];
	pkgCheck($read['review']['ok'] === false && $read['review']['reasons'] !== [], 'A refused operation is reviewed with its reasons.');
	$read = $installPage->read($store, $store->document(), PackageInstallForm::PATH, ['operation' => 'install', 'name' => 'tool', 'repository' => 'ghost'])->packet()['body']['data'];
	pkgCheck($read['review']['ok'] === false && str_contains($read['review']['reasons'][0], 'configured'), 'An unknown repository is a refusal in the review.');
	$fake->hold = true;
	$submit(PackageInstallForm::Start, ['operation' => 'install', 'name' => 'tool', 'repository' => 'acme']);
	$read = $installPage->read($store, $store->document(), PackageInstallForm::PATH, ['operation' => 'install', 'name' => 'tool', 'repository' => 'acme'])->packet()['body']['data'];
	pkgCheck($read['status']['state'] === 'running' && $read['review'] === null, 'While a job runs no review is offered.');
	$fake->release();
	pkgCheck($installPage->read($store, $store->document(), '/x')->packet()['status'] === 404, 'The Install reader serves its path only.');

	// 11. Registration: grants, routes, tabs.
	$grants = ['installed' => 'page-system-packagemanager-installed', 'available' => 'page-system-packagemanager',
		'repositories' => 'page-system-packagemanager-repositories', 'install' => 'page-system-packagemanager-installpackage'];
	pkgCheck(ApiPermission::PackagesInstalled->permits([$grants['installed']], [])
		&& !ApiPermission::PackagesInstalled->permits([$grants['available']], [])
		&& ApiPermission::PackagesAvailable->permits([$grants['available']], [])
		&& ApiPermission::PackageRepositories->permits([$grants['repositories']], [])
			&& ApiPermission::EditPackageRepositories->permits([$grants['repositories']], [])
			&& !ApiPermission::EditPackageRepositories->permits([$grants['repositories']], [], true)
		&& ApiPermission::PackageInstall->permits([$grants['install']], []) && ApiPermission::EditPackageInstall->permits([$grants['install']], [])
			&& !ApiPermission::EditPackageInstall->permits([$grants['repositories']], [])
		&& !ApiPermission::EditPackageInstall->permits([$grants['install'], 'user-config-readonly'], []),
			'Each tab has its own page grant; installing needs the install grant, not the repository grant.');
	$secret = str_repeat('P', 43);
	$routeDir = $root . '/routes';
	mkdir($routeDir, 0700);
	$users = ['installed' => [$grants['installed']], 'available' => [$grants['available']], 'repositories' => [$grants['repositories']],
		'install' => [$grants['install']], 'plain' => ['page-system-update-settings']];
	$config = '<freesense format="2.0"><system>';
	$keys = '';
	$n = 0;
	foreach ($users as $name => $held) {
		$config .= "<user><name>$name</name><scope>user</scope><uid>" . (3000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $held)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$routeStore = new ConfigurationStore($routeDir);
	$routeStore->initialize();
	$routeStore->save($config . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
	$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $routeDir, '', '', 0);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) {
			$server['HTTP_AUTHORIZATION'] = $bearer($user);
		}
		return $router->dispatch($server)->packet();
	};
	foreach (['/system/packages' => '/assets/system/packages-installed.js', '/system/packages/available' => '/assets/system/packages-available.js',
		'/system/packages/repositories' => '/assets/system/packages-repositories.js',
		'/system/packages/install' => '/assets/system/packages-install.js'] as $page => $module) {
		pkgCheck(ManagementRoute::resolve($page) === ManagementRoute::Shell
			&& ManagementRoute::resolve('/api/v1' . $page) === ManagementRoute::CatalogData
			&& ManagementRoute::resolve($module) === ManagementRoute::CatalogAsset, "$page resolves through the catalogue.");
		pkgCheck($call('GET', $page)['status'] === 200 && $call('GET', $module)['status'] === 200
			&& $call('GET', '/api/v1' . $page)['status'] === 401, "$page: shell and module need no credential, the data does.");
	}
	pkgCheck(ManagementRoute::resolve('/assets/system/packages-common.js') === ManagementRoute::PackagesScript
		&& $call('GET', '/assets/system/packages-common.js')['status'] === 200, 'The shared module is served.');
	pkgCheck($call('GET', '/api/v1/system/packages', 'plain')['status'] === 403
		&& $call('GET', '/api/v1/system/packages', 'available')['status'] === 403
		&& $call('GET', '/api/v1/system/packages/available', 'installed')['status'] === 403
		&& $call('GET', '/api/v1/system/packages/repositories', 'install')['status'] === 403
			&& $call('GET', '/api/v1/system/packages/install', 'repositories')['status'] === 403, 'A grant opens its own tab only.');
	// The router uses the real pkg: on a host without it (the portable check) every tab says so; on FreeBSD the tabs answer with data.
	$noPkg = !is_executable('/usr/sbin/pkg') && !is_executable('/usr/local/sbin/pkg');
	$expectAvailable = static fn($value): bool => $noPkg ? $value === false : is_bool($value);
	pkgCheck($expectAvailable($call('GET', '/api/v1/system/packages', 'installed')['body']['data']['available'])
		&& $expectAvailable($call('GET', '/api/v1/system/packages/available', 'available')['body']['data']['available'])
		&& $call('GET', '/api/v1/system/packages/install', 'install')['body']['data']['status']['state'] === 'idle'
			&& $call('GET', '/api/v1/system/packages/repositories', 'repositories')['status'] === 200, 'Without pkg every tab still answers.');
	pkgCheck($call('GET', '/api/v1/system/packages/install?operation=install;rm', 'install')['status'] === 400
		&& $call('GET', '/api/v1/system/packages/available?x=1', 'available')['status'] === 400
		&& $call('GET', '/api/v1/system/packages/install?offset=-1', 'install')['status'] === 400, 'Unknown query fields and malformed values are refused.');
	foreach ([...PackageRepositoryForm::cases(), ...PackageInstallForm::cases()] as $form) {
		$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		pkgCheck($put['status'] === 403 && !isset($put['body']['data']), "{$form->value} answers 403 without the grant.");
	}
	$put = $call('PUT', PackageInstallForm::Start->path(), 'repositories',
		['HTTP_X_FREESENSE_COMMAND' => 'startPackageOperation', 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
	pkgCheck($put['status'] === 403, 'The repository grant does not start an install.');
} finally {
	pkgRemove($root);
}
echo "Package manager checks passed.\n";
