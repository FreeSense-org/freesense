<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Installer\ConsoleTerminal;
use FreeSense\Installer\GuidedInstaller;
use FreeSense\Installer\GuidedTerminal;
use FreeSense\Installer\HostProbe;
use FreeSense\Installer\InstallConfiguration;
use FreeSense\Installer\SystemProbe;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';

function checkGuided(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** Answers come from a queue. D takes the default, B goes back, anything else is typed. */
final class ScriptedTerminal implements GuidedTerminal {
	public array $said = [];
	public function __construct(private array $answers) {}
	private array $titles = [];
	public function begin(array $titles, array $info = []): void { $this->titles = array_values($titles); }
	public function step(int $index): void { $this->said[] = ($index + 1) . ' of ' . count($this->titles) . '  /  ' . $this->titles[$index]; }
	public function progress(int $done, int $total, string $label): void { $this->said[] = "$done/$total $label"; }
	public function say(string $text): void { $this->said[] = $text; }
	private function next(?string $default): ?string {
		if ($this->answers === []) throw new RuntimeException('Script ran out of answers.');
		$a = array_shift($this->answers);
		return $a === 'B' ? null : ($a === 'D' ? $default : $a);
	}
	public function ask(string $prompt, ?string $default = null): ?string { return $this->next($default); }
	public function askHidden(string $prompt): ?string { return $this->next(null); }
	public function choose(string $title, array $options, ?string $default = null): ?string {
		$a = $this->next($default);
		if ($a !== null && !isset($options[$a])) throw new RuntimeException("Script chose '$a' which is not offered for $title.");
		return $a;
	}
	public function heard(string $needle): bool {
		foreach ($this->said as $line) if (str_contains($line, $needle)) return true;
		return false;
	}
}

final class FakeProbe implements SystemProbe {
	public function __construct(private array $disks, private array $nics = ['em0', 'em1', 'em2'], private string $firmware = 'uefi') {}
	public function disks(): array { return $this->disks; }
	public function nics(): array { return $this->nics; }
	public function firmware(): string { return $this->firmware; }
}

$gib = 1024 ** 3;
$one = ['da0' => ['bytes' => 32 * $gib, 'model' => 'Test SSD']];
$three = ['da0' => ['bytes' => 32 * $gib, 'model' => 'A'], 'da1' => ['bytes' => 32 * $gib, 'model' => 'B'], 'da2' => ['bytes' => 32 * $gib, 'model' => 'C']];

// The shortest path: take every default, then confirm.
$t = new ScriptedTerminal(['1', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'correct horse battery',
	'correct horse battery', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($one), 'file:///media/repo'))->run();
checkGuided($result !== null, 'The default path installs.');
$config = InstallConfiguration::fromArray($result);
checkGuided($config->disks === ['da0'] && $config->filesystem === 'zfs' && $config->layout === 'stripe' && $config->swap === 1024, 'One disk defaults to ZFS with 1 GiB swap.');
$settings = $config->settings;
checkGuided($settings->hostname === 'FreeSense' && $settings->wan['device'] === 'em0' && $settings->wan['mode'] === 'dhcp'
	&& $settings->lan['device'] === 'em1', 'Default names and devices.');
checkGuided($settings->lan['address'] === '192.168.1.1' && $settings->lan['from'] === '192.168.1.100'
	&& $settings->webui === ['mode' => 'enabled', 'port' => 443], 'Default LAN and web interface.');
checkGuided(password_verify('correct horse battery', $config->adminHash) && $config->console === 'both', 'Password and console.');
checkGuided($t->heard('1 of 11  /  Choose storage') && $t->heard('11 of 11  /  Review installation') && $t->heard('https://192.168.1.1:443/'),
	'Step headings and the summary show where the web interface listens.');
checkGuided($config->storageRequest(['da0' => 32 * $gib], 'uefi')->swapMebibytes === 1024, 'The result becomes a storage request.');

// UFS on one disk, a fixed WAN, a custom LAN with its own pool, the web interface on another port, a serial console.
$t = new ScriptedTerminal(['da0', 'ufs', '0', 'D', 'edge-2', 'corp.example', 'Europe/Copenhagen', '1.1.1.1 9.9.9.9',
	'em2', 'static', '203.0.113.10', '28', '203.0.113.1', 'none',
	'em0', '10.9.0.1', '24', 'yes', '10.9.0.50', '10.9.0.99',
	'enabled', '8443', 'serial', 'a different long password', 'a different long password', GuidedInstaller::CONFIRM]);
$config = InstallConfiguration::fromArray((new GuidedInstaller($t, new FakeProbe($one), 'file:///media/repo'))->run() ?? []);
checkGuided($config->filesystem === 'ufs' && $config->swap === 0 && $config->console === 'serial', 'UFS without swap on a serial console.');
checkGuided($config->settings->wan['address'] === '203.0.113.10' && $config->settings->wan['prefix'] === 28 && $config->settings->wan['ipv6'] === 'none', 'Static WAN.');
checkGuided($config->settings->lan['device'] === 'em0' && $config->settings->lan['from'] === '10.9.0.50' && $config->settings->webui['port'] === 8443
	&& $config->settings->dns === ['1.1.1.1', '9.9.9.9'], 'Custom LAN, DNS and port.');

// Several disks offer ZFS layouts and no UFS.
$t = new ScriptedTerminal(['1 2 3', 'zfs-raidz1', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'password 12345',
	'password 12345', GuidedInstaller::CONFIRM]);
$config = InstallConfiguration::fromArray((new GuidedInstaller($t, new FakeProbe($three), 'file:///media/repo'))->run() ?? []);
checkGuided($config->disks === ['da0', 'da1', 'da2'] && $config->layout === 'raidz1' && $config->filesystem === 'zfs', 'Three disks as raidz1.');
$refused = new ScriptedTerminal(['1 2', 'ufs']);
try {
	(new GuidedInstaller($refused, new FakeProbe($three), 'file:///media/repo'))->run();
	throw new RuntimeException('UFS must not be offered for two disks.');
} catch (RuntimeException $e) {
	checkGuided(str_contains($e->getMessage(), 'not offered'), 'UFS is not offered for several disks.');
}

// Bad answers are explained and asked again: a wrong disk, a gateway off the network, mismatched passwords, a wrong confirmation.
$t = new ScriptedTerminal(['da9', 'nope', 'da0', 'D', 'abc', '2048', 'D', 'D', 'D', 'D', 'D',
	'D', 'static', '203.0.113.10', '24', '198.51.100.1', 'D', 'D', 'static', '203.0.113.10', '24', '203.0.113.1', 'D',
	'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'short', 'long enough password', 'different password', 'long enough password', 'long enough password',
		'maybe', 'B', 'D', 'long enough password', 'long enough password', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($one), 'file:///media/repo'))->run();
checkGuided($result !== null && $result['storage']['swap'] === 2048 && $result['admin_password'] === 'long enough password', 'The wizard recovers from bad answers.');
checkGuided($t->heard('There is no disk da9.') && $t->heard('Enter a whole number.') && $t->heard('The WAN gateway is not on the WAN network.')
	&& $t->heard('The password must be 8 to 72 characters.') && $t->heard('The two passwords differ.'), 'Each mistake is explained.');

// Back goes to the previous question and keeps going from there.
$t = new ScriptedTerminal(['1', 'D', 'B', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'password 12345',
	'password 12345', GuidedInstaller::CONFIRM]);
checkGuided((new GuidedInstaller($t, new FakeProbe($one), 'file:///media/repo'))->run() !== null, 'Back and forward again.');

// Nothing to install on, or no network device: the wizard says so and stops.
$t = new ScriptedTerminal([]);
checkGuided((new GuidedInstaller($t, new FakeProbe([]), 'file:///media/repo'))->run() === null && $t->heard('No installable disk'), 'No disks.');
$t = new ScriptedTerminal([]);
checkGuided((new GuidedInstaller($t, new FakeProbe($one, []), 'file:///media/repo'))->run() === null && $t->heard('at least one network device'), 'No network device.');

// One network device: installing a single-interface appliance is an explicit choice; a fixed address may have no gateway.
$t = new ScriptedTerminal(['1', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'static', '192.168.10.5', '24', '', 'none', 'single', 'D', 'D', 'D',
	'password 12345', 'password 12345', GuidedInstaller::CONFIRM]);
$config = InstallConfiguration::fromArray((new GuidedInstaller($t, new FakeProbe($one, ['em0']), 'file:///media/repo'))->run() ?? []);
checkGuided($config->settings->lan === null && $config->settings->wan['address'] === '192.168.10.5' && $config->settings->wan['gateway'] === null
	&& $t->heard('Only one network device') && $t->heard('https://192.168.10.5:443/'), 'Single-interface install.');
// Stopping there installs nothing, and no default answers it.
$stop = new ScriptedTerminal(['1', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'stop']);
checkGuided((new GuidedInstaller($stop, new FakeProbe($one, ['em0']), 'file:///media/repo'))->run() === null && $stop->heard('Nothing was changed'),
	'One device without the choice.');
$single = $config->settings->apply(FreeSense\Config\ConfigurationStore::INITIAL_XML, static fn(string $d): bool => $d === 'em0');
checkGuided(!str_contains($single, '<lan>') && !str_contains($single, '<dhcpd>') && !str_contains($single, 'blockpriv') && !str_contains($single, 'upstream4')
	&& str_contains($single, '<active_interface>lo0</active_interface>'), $single);
// With several devices the LAN question offers the single-interface appliance too.
$t = new ScriptedTerminal(['1', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'D', 'none', 'D', 'D', 'D', 'password 12345', 'password 12345',
	GuidedInstaller::CONFIRM]);
$config = InstallConfiguration::fromArray((new GuidedInstaller($t, new FakeProbe($one), 'file:///media/repo'))->run() ?? []);
checkGuided($config->settings->lan === null && $config->settings->wan['mode'] === 'dhcp', 'No LAN with several devices.');

// Storage options: encryption with a passphrase asked twice, protected and mirrored swap, a hybrid boot scheme, pool name, ESP and sector size.
$two = ['da0' => ['bytes' => 32 * $gib, 'model' => 'A'], 'da1' => ['bytes' => 32 * $gib, 'model' => 'B']];
$t = new ScriptedTerminal(['1 2', 'zfs-mirror', '2048', 'custom', 'yes', 'short', 'disk pass 12345', 'other pass 12345', 'disk pass 12345', 'disk pass 12345', 'yes', 'yes', 'both', 'tank',
	'no', '128', ...array_fill(0, 15, 'D'), 'password 12345', 'password 12345', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($two), 'file:///media/repo'))->run();
checkGuided($result !== null, 'The custom storage path finishes.');
$storage = $result['storage'];
checkGuided($storage['encrypt'] === true && $storage['passphrase'] === 'disk pass 12345' && $storage['encrypt_swap'] === true && $storage['mirror_swap'] === true
	&& $storage['firmware'] === 'both' && $storage['pool'] === 'tank' && $storage['force_4k'] === false && $storage['esp'] === 128, 'Every custom storage answer reaches the configuration.');
checkGuided($t->heard('The passphrase must be 8 to 128') && $t->heard('The two passphrases differ.') && $t->heard('GELI encryption') && $t->heard('mirrored'),
	'Passphrase mistakes are explained and the summary names the protection.');
$request = InstallConfiguration::fromArray($result)->storageRequest(['da0' => 32 * $gib, 'da1' => 32 * $gib], 'uefi');
checkGuided($request->encrypt && $request->mirrorSwap && $request->firmware === 'both', 'The configuration becomes a storage request.');
// Defaults ask nothing more and add nothing to the file.
$t = new ScriptedTerminal(['1 2', ...array_fill(0, 18, 'D'), 'password 12345', 'password 12345', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($two), 'file:///media/repo'))->run();
checkGuided($result !== null && array_keys($result['storage']) === ['disks', 'firmware', 'filesystem', 'layout', 'swap', 'pool'], 'Default storage options leave the file short.');
// UFS mirror is offered for several disks and striped mirrors for four.
$t = new ScriptedTerminal(['1 2', 'ufs-mirror', '1024', ...array_fill(0, 16, 'D'), 'password 12345', 'password 12345', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($two), 'file:///media/repo'))->run();
checkGuided($result !== null && $result['storage']['filesystem'] === 'ufs' && $result['storage']['layout'] === 'mirror' && $t->heard('UFS mirror'), 'A UFS mirror through the wizard.');
$four = $two + ['da2' => ['bytes' => 32 * $gib, 'model' => 'C'], 'da3' => ['bytes' => 32 * $gib, 'model' => 'D']];
$t = new ScriptedTerminal(['1 2 3 4', 'zfs-raid10', ...array_fill(0, 17, 'D'), 'password 12345', 'password 12345', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($four), 'file:///media/repo'))->run();
checkGuided($result !== null && $result['storage']['layout'] === 'raid10', 'Striped mirrors through the wizard.');
$refused = new ScriptedTerminal(['1 2 3', 'zfs-raid10']);
try {
	(new GuidedInstaller($refused, new FakeProbe($three), 'file:///media/repo'))->run();
	throw new RuntimeException('raid10 must not be offered for three disks.');
} catch (RuntimeException $e) {
	checkGuided(str_contains($e->getMessage(), 'not offered'), 'raid10 needs an even number of disks.');
}
// Back out of the very first question cancels.
$t = new ScriptedTerminal(['B']);
checkGuided((new GuidedInstaller($t, new FakeProbe($one), 'file:///media/repo'))->run() === null, 'Cancel at the first question.');

// The host probe reads FreeBSD tools and hides disks that are busy (the installer medium).
$canned = static function (array $argv): string {
	$cmd = implode(' ', $argv);
	return match (true) {
		str_starts_with($cmd, '/sbin/mount -p') => "/dev/gpt/rootfs\t/\tufs\trw\t1\t1\n/dev/da1p2\t/media\tcd9660\tro\t0\t0\n",
		str_starts_with($cmd, '/sbin/geom label status') => "gpt/rootfs N/A da1p3\n",
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da0') =>
			"da0\n\t512\t# sectorsize\n\t34359738368\t# mediasize in bytes (32G)\n\t67108864\t# mediasize in sectors\n\t512\n\t0\n\t4161\n\t255\n\t63\n\tVMware Virtual S\t# Disk descr.\n",
		str_starts_with($cmd, '/usr/sbin/diskinfo -v ada0') =>
			"ada0\n\t512\t# sectorsize\n\t512110190592\t# mediasize in bytes (477G)\n\t1000215216\t# mediasize in sectors\n\t512\n\t0\n\t0\n\t0\n\t0\n\tSamsung SSD 860\t# Disk descr.\n",
		default => '',
	};
};
$hostFacts = new FakeSystemFacts(['kern.disks' => 'cd0 da1 da0 ada0', 'machdep.bootmethod' => 'UEFI']);
$hostFacts->interfaceRows = array_map(static fn(string $name): array => ['name' => $name], ['em0', 'em1', 'lo0', 'pflog0', 'enc0', 'igb0', 'vlan0']);
$host = new HostProbe($canned, $hostFacts);
$found = $host->disks();
checkGuided(array_keys($found) === ['da0', 'ada0'] && $found['da0']['bytes'] === 34359738368 && $found['ada0']['model'] === 'Samsung SSD 860',
	'The probe lists free disks and skips the one under the installer.');
checkGuided($host->nics() === ['em0', 'em1', 'igb0'] && $host->firmware() === 'uefi', 'The probe lists physical network devices and the boot method.');

// Missing sysctl values: no disks, and a BIOS firmware answer as before.
$bare = new HostProbe($canned, new FakeSystemFacts());
checkGuided($bare->disks() === [] && $bare->firmware() === 'bios', 'Without sysctl values the probe lists no disks and reports BIOS.');

// The real console terminal over in-memory streams.
$in = fopen('php://memory', 'w+');
fwrite($in, "\n2\nback\nvalue\nsecret with spaces \nserial password\r\n");
rewind($in);
$out = fopen('php://memory', 'w+');
$term = new ConsoleTerminal($in, $out);
checkGuided($term->choose('Pick', ['a' => 'Alpha', 'b' => 'Beta'], 'a') === 'a', 'Enter takes the default choice.');
checkGuided($term->choose('Pick', ['a' => 'Alpha', 'b' => 'Beta'], 'a') === 'b', 'A number picks a choice.');
checkGuided($term->ask('Name', 'x') === null, 'Typing back returns null.');
checkGuided($term->ask('Name', 'x') === 'value', 'An answer is returned.');
checkGuided($term->askHidden('Password') === 'secret with spaces ', 'A hidden answer keeps its spaces.');
checkGuided($term->askHidden('Password') === 'serial password', 'A serial line ending is not part of the password.');
rewind($out);
checkGuided(str_contains((string)stream_get_contents($out), '1  Alpha  (default)'), 'Choices are numbered and the default is marked.');
try {
	$term->ask('More');
	throw new RuntimeException('End of input must raise.');
} catch (RuntimeException $e) {
	checkGuided(str_contains($e->getMessage(), 'closed'), 'End of input is reported.');
}
// From saved settings the wizard asks only about storage and the console.
$savedXml = \FreeSense\Config\ConfigurationStore::INITIAL_XML;
$t = new ScriptedTerminal(['1', 'D', 'D', 'D', 'D', GuidedInstaller::CONFIRM]);
$result = (new GuidedInstaller($t, new FakeProbe($one, ['em0']), 'file:///media/repo', $savedXml))->run();
checkGuided($result !== null && !isset($result['settings']) && !isset($result['admin_password']) && $result['restore_configuration'] === $savedXml,
	'The saved path returns the configuration and no settings.');
checkGuided(InstallConfiguration::fromArray($result)->fullName() === 'FreeSense.home.arpa' && $t->heard('restored from the saved configuration')
	&& !$t->heard('WAN network'), 'The saved path skips the network questions and shows the summary.');
echo "Guided installer passed defaults, every storage and network choice, retries, back, cancel, host probe and the console terminal.\n";
