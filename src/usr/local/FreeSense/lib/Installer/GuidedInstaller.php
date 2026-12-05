<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;
use RuntimeException;

/*
 * The guided installer: one question at a time, with a sensible default for each, Back at every step and the real
 * validators behind every answer. It returns the same configuration array the unattended file uses.
 */
final class GuidedInstaller {
	public const string CONFIRM = 'INSTALL';
	/** step method => heading, shown as "N of M  /  heading" like the 1.2 guided installer */
	private const array STEPS = ['disks' => 'Choose storage', 'filesystem' => 'File system', 'swap' => 'Swap', 'options' => 'Storage options', 'identity' => 'Name and time zone',
		'wan' => 'WAN connection', 'lan' => 'LAN network', 'webui' => 'Web interface', 'console' => 'Console', 'password' => 'Administrator password',
		'confirm' => 'Review installation'];

	/** @var array<string, mixed> */
	private array $a = [];

	/** Steps that a saved configuration answers: names, network, web interface and the administrator account. */
	private const array SAVED = ['identity', 'wan', 'lan', 'webui', 'password'];

	/** @param ?string $restoreXml a validated saved configuration: the wizard then asks only about storage and the console */
	public function __construct(private readonly GuidedTerminal $t, private readonly SystemProbe $probe, private readonly string $repository = 'file:///media/repo',
		private readonly ?string $restoreXml = null) {}

	/** @return ?array<string, mixed> the installation configuration, or null when the administrator cancels */
	public function run(): ?array {
		$disks = $this->probe->disks();
		if ($disks === []) {
			$this->t->say('No installable disk was found. Disks that hold the installer medium or a mounted file system are hidden.');
			return null;
		}
		if ($this->restoreXml === null && $this->probe->nics() === []) {
			$this->t->say('The installer needs at least one network device.');
			return null;
		}
		$this->t->say('Press Enter to accept a default. Esc or back returns to the previous question.');
		$titles = $this->restoreXml === null ? self::STEPS : array_diff_key(self::STEPS, array_flip(self::SAVED));
		if ($this->restoreXml === null && $this->oneDevice()) {
			// One network device: the LAN step asks whether this really is a single-interface appliance.
			$titles['wan'] = 'Network';
			$titles['lan'] = 'Appliance type';
			$this->t->say('Only one network device was found.');
		}
		$steps = array_keys($titles);
		$this->t->begin(array_values($titles), ['Firmware' => strtoupper($this->probe->firmware()), 'Disks' => (string)count($disks),
			'Network ports' => (string)count($this->probe->nics())]);
		$i = 0;
		while ($i < count($steps)) {
			$this->t->step($i);
			$result = $this->{$steps[$i]}();
			if ($result === 'cancel') {
				return null;
			}
			$i = $result === 'back' ? max(0, $i - 1) : $i + 1;
		}
		return $this->configuration();
	}

	/** @return array<string, mixed> */
	public function configuration(): array {
		$storage = ['disks' => $this->a['disks'], 'firmware' => 'auto', 'filesystem' => $this->a['filesystem'], 'layout' => $this->a['layout'],
			'swap' => $this->a['swap'], 'pool' => $this->a['pool'] ?? 'FreeSense'];
		if (($this->a['scheme'] ?? 'auto') !== 'auto') {
			$storage['firmware'] = $this->a['scheme'];
		}
		if (($this->a['esp'] ?? StorageRequest::DEFAULT_ESP_MEBIBYTES) !== StorageRequest::DEFAULT_ESP_MEBIBYTES) {
			$storage['esp'] = $this->a['esp'];
		}
		foreach (['encrypt_swap', 'mirror_swap'] as $flag) {
			if ($this->a[$flag] ?? false) {
				$storage[$flag] = true;
			}
		}
		if ($this->a['force_4k'] ?? true) {
			// The default; written only when turned off so the file stays short.
		} else {
			$storage['force_4k'] = false;
		}
		if ($this->a['encrypt'] ?? false) {
			$storage['encrypt'] = true;
			$storage['passphrase'] = $this->a['passphrase'];
		}
		if ($this->restoreXml !== null) {
			return ['storage' => $storage, 'restore_configuration' => $this->restoreXml, 'repository' => $this->repository, 'console' => $this->a['console']];
		}
		return ['storage' => $storage, 'settings' => $this->settings(), 'repository' => $this->repository,
			'console' => $this->a['console'], 'admin_password' => $this->a['password']];
	}

	private function disks(): string {
		$disks = $this->probe->disks();
		$names = array_keys($disks);
		$this->t->say('Disks that can be installed on:');
		foreach ($names as $n => $name) {
			$this->t->say(sprintf('  %d  %-8s %7.1f GiB  %s', $n + 1, $name, $disks[$name]['bytes'] / 1073741824, $disks[$name]['model']));
		}
		while (true) {
			$answer = $this->t->ask('Disk numbers or names to install on, separated by spaces', count($names) === 1 ? '1' : null);
			if ($answer === null) {
				return 'cancel';
			}
			$chosen = [];
			foreach (preg_split('/[\s,]+/', trim($answer), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $token) {
				$name = ctype_digit($token) ? ($names[(int)$token - 1] ?? null) : (isset($disks[$token]) ? $token : null);
				if ($name === null) {
					$this->t->say("There is no disk $token.");
					continue 2;
				}
				$chosen[$name] = true;
			}
			if ($chosen === []) {
				$this->t->say('Choose at least one disk.');
				continue;
			}
			$this->a['disks'] = array_keys($chosen);
			return 'next';
		}
	}

	private function filesystem(): string {
		$count = count($this->a['disks']);
		$options = ['zfs-stripe' => 'ZFS, no redundancy, with boot environments' . ($count > 1 ? ' (disks are striped)' : '')];
		if ($count === 1) {
			$options['ufs'] = 'UFS, one disk, simple and light';
		} else {
			$options['ufs-mirror'] = 'UFS mirror (gmirror), every disk holds a full copy';
		}
		foreach (['mirror' => 2, 'raid10' => 4, 'raidz1' => 3, 'raidz2' => 4, 'raidz3' => 5] as $layout => $minimum) {
			if ($count >= $minimum && ($layout !== 'raid10' || $count % 2 === 0)) {
				$options["zfs-$layout"] = "ZFS $layout" . match ($layout) {
					'mirror' => ', every disk holds a full copy',
					'raid10' => ', striped mirrors of two disks each',
					default => ', survives ' . substr($layout, -1) . ' failed disk' . (substr($layout, -1) === '1' ? '' : 's'),
				};
			}
		}
		$default = $count >= 2 ? ($count >= 3 ? 'zfs-raidz1' : 'zfs-mirror') : 'zfs-stripe';
		$choice = $this->t->choose('File system', $options, $default);
		if ($choice === null) {
			return 'back';
		}
		$this->a['filesystem'] = str_starts_with($choice, 'ufs') ? 'ufs' : 'zfs';
		$this->a['layout'] = $choice === 'ufs' ? 'stripe' : substr($choice, 4);
		return 'next';
	}

	private function swap(): string {
		while (true) {
			$answer = $this->t->ask('Swap size in MiB, 0 for none', '1024');
			if ($answer === null) {
				return 'back';
			}
			if (!ctype_digit($answer)) {
				$this->t->say('Enter a whole number.');
				continue;
			}
			// Swap protection is asked again in the storage options, so a changed size starts from none.
			unset($this->a['encrypt_swap'], $this->a['mirror_swap']);
			try {
				$this->storageRequest((int)$answer);
			} catch (InvalidArgumentException $error) {
				$this->t->say($error->getMessage());
				continue;
			}
			$this->a['swap'] = (int)$answer;
			return 'next';
		}
	}

	/** Defaults are the safe ordinary install; the custom path offers every option the 1.2 installer had. */
	private function options(): string {
		$this->a += ['encrypt' => false, 'passphrase' => null, 'encrypt_swap' => false, 'mirror_swap' => false, 'force_4k' => true, 'scheme' => 'auto',
			'pool' => 'FreeSense', 'esp' => StorageRequest::DEFAULT_ESP_MEBIBYTES];
		$mode = $this->t->choose('Storage options', ['defaults' => 'Defaults: no disk encryption, 4 KiB sectors, boot as this machine did',
			'custom' => 'Choose disk encryption, swap protection, pool name and boot scheme'], 'defaults');
		if ($mode === null) {
			return 'back';
		}
		$zfs = $this->a['filesystem'] === 'zfs';
		$many = count($this->a['disks']) > 1;
		$swap = $this->a['swap'] > 0;
		$chosen = ['encrypt' => false, 'passphrase' => null, 'encrypt_swap' => false, 'mirror_swap' => false, 'force_4k' => true, 'scheme' => 'auto',
			'pool' => 'FreeSense', 'esp' => StorageRequest::DEFAULT_ESP_MEBIBYTES];
		if ($mode === 'custom') {
			if ($zfs) {
				$encrypt = $this->t->choose('Disk encryption', ['no' => 'None', 'yes' => 'GELI (AES-XTS 256): the passphrase is asked at every boot'], 'no');
				if ($encrypt === null) {
					return 'back';
				}
				if ($encrypt === 'yes') {
					$chosen['encrypt'] = true;
					$chosen['passphrase'] = $this->passphrase();
					if ($chosen['passphrase'] === null) {
						return 'back';
					}
				}
			}
			if ($swap) {
				$protect = $this->t->choose('Swap protection', ['no' => 'Plain swap', 'yes' => 'Encrypt swap with a new random key at every boot (no crash dumps)'],
					$chosen['encrypt'] ? 'yes' : 'no');
				if ($protect === null) {
					return 'back';
				}
				$chosen['encrypt_swap'] = $protect === 'yes';
				if ($many) {
					$mirror = $this->t->choose('Swap on several disks', ['no' => 'Swap on the first disk only', 'yes' => 'Swap on every disk, mirrored (gmirror)'], 'no');
					if ($mirror === null) {
						return 'back';
					}
					$chosen['mirror_swap'] = $mirror === 'yes';
				}
			}
			$scheme = $this->t->choose('Boot scheme', ['auto' => 'As this machine booted (' . strtoupper($this->probe->firmware()) . ')',
				'both' => 'UEFI and BIOS (the disks boot in either kind of machine)', 'uefi' => 'UEFI only', 'bios' => 'BIOS only'], 'auto');
			if ($scheme === null) {
				return 'back';
			}
			$chosen['scheme'] = $scheme;
			if ($zfs) {
				$pool = $this->t->ask('ZFS pool name', 'FreeSense');
				$fourK = $pool === null ? null : $this->t->choose('ZFS sector size', ['yes' => '4 KiB sectors (ashift=12, fits modern disks)', 'no' => 'Let ZFS detect the sector size'], 'yes');
				if ($pool === null || $fourK === null) {
					return 'back';
				}
				$chosen['pool'] = $pool;
				$chosen['force_4k'] = $fourK === 'yes';
			}
			if ($scheme !== 'bios' && ($scheme !== 'auto' || $this->probe->firmware() === 'uefi')) {
				$esp = $this->t->ask('EFI partition size in MiB', (string)StorageRequest::DEFAULT_ESP_MEBIBYTES);
				if ($esp === null) {
					return 'back';
				}
				$chosen['esp'] = ctype_digit($esp) ? (int)$esp : -1;
			}
		}
		$before = $this->a;
		$this->a = $chosen + $this->a;
		try {
			$this->storageRequest($this->a['swap']);
		} catch (InvalidArgumentException $error) {
			$this->a = $before;
			$this->t->say($error->getMessage());
			return $this->options();
		}
		return 'next';
	}

	private function passphrase(): ?string {
		while (true) {
			$one = $this->t->askHidden('Disk passphrase (' . StorageRequest::MINIMUM_PASSPHRASE_BYTES . ' to ' . StorageRequest::MAXIMUM_PASSPHRASE_BYTES
				. ' printable ASCII characters). Without it the data cannot be recovered');
			if ($one === null) {
				return null;
			}
			if (strlen($one) < StorageRequest::MINIMUM_PASSPHRASE_BYTES || strlen($one) > StorageRequest::MAXIMUM_PASSPHRASE_BYTES || preg_match('/\A[\x20-\x7e]+\z/D', $one) !== 1) {
				$this->t->say('The passphrase must be ' . StorageRequest::MINIMUM_PASSPHRASE_BYTES . ' to ' . StorageRequest::MAXIMUM_PASSPHRASE_BYTES . ' printable ASCII characters.');
				continue;
			}
			$two = $this->t->askHidden('Type it again');
			if ($two === null) {
				continue;
			}
			if (!hash_equals($one, $two)) {
				$this->t->say('The two passphrases differ.');
				continue;
			}
			return $one;
		}
	}

	private function identity(): string {
		while (true) {
			$host = $this->t->ask('Host name', 'FreeSense');
			if ($host === null) {
				return 'back';
			}
			$domain = $this->t->ask('Domain', 'home.arpa');
			$zone = $this->t->ask('Time zone', 'Etc/UTC');
			$dns = $this->t->ask('DNS servers, separated by spaces, empty to use the ones the WAN provides', '');
			if ($domain === null || $zone === null || $dns === null) {
				return 'back';
			}
			$this->a['identity'] = ['hostname' => $host, 'domain' => $domain, 'timezone' => $zone, 'dns' => preg_split('/[\s,]+/', trim($dns), -1, PREG_SPLIT_NO_EMPTY) ?: []];
			if ($this->validSettings()) {
				return 'next';
			}
		}
	}

	private function wan(): string {
		$nics = $this->probe->nics();
		while (true) {
			$one = $this->oneDevice();
			$device = $this->t->choose($one ? 'Network device' : 'WAN network device (towards the internet)', array_combine($nics, $nics), $nics[0]);
			if ($device === null) {
				return 'back';
			}
			$mode = $this->t->choose($one ? 'Addressing' : 'WAN addressing',
				['dhcp' => $one ? 'DHCP from your network' : 'DHCP from your provider', 'static' => 'A fixed address'], 'dhcp');
			if ($mode === null) {
				continue;
			}
			$wan = ['device' => $device, 'mode' => $mode];
			if ($mode === 'static') {
				$address = $this->t->ask($one ? 'IPv4 address' : 'WAN IPv4 address');
				$prefix = $this->t->ask($one ? 'Prefix length' : 'WAN prefix length', '24');
				$gateway = $one ? $this->t->ask('Gateway, empty for none', '') : $this->t->ask('WAN gateway');
				if ($address === null || $prefix === null || $gateway === null) {
					continue;
				}
				$wan += ['address' => $address, 'prefix' => ctype_digit($prefix) ? (int)$prefix : -1] + ($gateway === '' ? [] : ['gateway' => $gateway]);
			}
			$ipv6 = $this->t->choose($one ? 'IPv6' : 'WAN IPv6', ['dhcp6' => 'Get an IPv6 address by DHCPv6', 'none' => $one ? 'No IPv6' : 'No IPv6 on the WAN'], 'dhcp6');
			if ($ipv6 === null) {
				continue;
			}
			$wan['ipv6'] = $ipv6;
			$this->a['wan'] = $wan;
			if ($this->validSettings()) {
				return 'next';
			}
		}
	}

	private function lan(): string {
		if ($this->oneDevice()) {
			return $this->oneInterface();
		}
		$nics = array_values(array_diff($this->probe->nics(), [$this->a['wan']['device']]));
		while (true) {
			$device = $this->t->choose('LAN network device (your network)', array_combine($nics, $nics)
				+ ['none' => 'No LAN: a single-interface appliance on the first device'], $nics[0]);
			if ($device === null) {
				return 'back';
			}
			if ($device === 'none') {
				$this->a['lan'] = null;
				if ($this->validSettings()) {
					return 'next';
				}
				continue;
			}
			$address = $this->t->ask('LAN IPv4 address of this firewall', '192.168.1.1');
			$prefix = $this->t->ask('LAN prefix length', '24');
			if ($address === null || $prefix === null) {
				continue;
			}
			$dhcp = $this->t->choose('DHCP server on the LAN', ['yes' => 'Hand out addresses to LAN clients', 'no' => 'No DHCP server'], 'yes');
			if ($dhcp === null) {
				continue;
			}
			$lan = ['device' => $device, 'address' => $address, 'prefix' => ctype_digit($prefix) ? (int)$prefix : -1, 'dhcp' => $dhcp === 'yes'];
			if ($dhcp === 'yes') {
				$from = $this->t->ask('DHCP range start, empty for the default pool', '');
				$to = $from === null || $from === '' ? '' : $this->t->ask('DHCP range end', '');
				if ($from === null || $to === null) {
					continue;
				}
				if ($from !== '') {
					$lan += ['from' => $from, 'to' => $to];
				}
			}
			$this->a['lan'] = $lan;
			if ($this->validSettings()) {
				return 'next';
			}
		}
	}

	/** Never chosen by default: a firewall whose second card is not detected must not become a single appliance unnoticed. */
	private function oneInterface(): string {
		while (true) {
			$choice = $this->t->choose('Only one network device was found. A router needs two', [
				'stop' => 'Stop: this machine should have two network devices',
				'single' => 'Install a single-interface appliance (a server or proxy on the local network)']);
			if ($choice === null) {
				return 'back';
			}
			if ($choice === 'stop') {
				$this->t->say('Check the second network card and its driver, then start the installer again. Nothing was changed.');
				return 'cancel';
			}
			$this->a['lan'] = null;
			if ($this->validSettings()) {
				return 'next';
			}
			return 'back';
		}
	}

	private function webui(): string {
		while (true) {
			$where = $this->single() ? 'On its address, from private networks, over HTTPS' : 'On the LAN address, over HTTPS';
			$mode = $this->t->choose('Where the web interface listens', ['enabled' => $where, 'disabled' => 'Nowhere, manage from the console only'], 'enabled');
			if ($mode === null) {
				return 'back';
			}
			$port = 443;
			if ($mode === 'enabled') {
				$answer = $this->t->ask('HTTPS port', '443');
				if ($answer === null) {
					continue;
				}
				$port = ctype_digit($answer) ? (int)$answer : -1;
			}
			$this->a['webui'] = ['mode' => $mode, 'port' => $port];
			if ($this->validSettings()) {
				return 'next';
			}
		}
	}

	private function console(): string {
		$choice = $this->t->choose('Console', ['both' => 'Screen and serial port', 'video' => 'Screen only', 'serial' => 'Serial port only'], 'both');
		if ($choice === null) {
			return 'back';
		}
		$this->a['console'] = $choice;
		return 'next';
	}

	private function password(): string {
		while (true) {
			$one = $this->t->askHidden('Administrator password for the user "admin" (8 to 72 characters)');
			if ($one === null) {
				return 'back';
			}
			if (strlen($one) < InstallConfiguration::MINIMUM_PASSWORD_BYTES || strlen($one) > InstallConfiguration::MAXIMUM_PASSWORD_BYTES) {
				$this->t->say('The password must be 8 to 72 characters.');
				continue;
			}
			$two = $this->t->askHidden('Type it again');
			if ($two === null) {
				continue;
			}
			if (!hash_equals($one, $two)) {
				$this->t->say('The two passwords differ.');
				continue;
			}
			$this->a['password'] = $one;
			return 'next';
		}
	}

	private function confirm(): string {
		$s = $this->restoreXml === null ? $this->settings() : null;
		$this->t->say("\nSummary");
		$this->t->say('  Disks       ' . implode(', ', $this->a['disks']));
		$this->t->say('  File system ' . ($this->a['filesystem'] === 'ufs' ? 'UFS' . ($this->a['layout'] === 'mirror' ? ' mirror' : '') : 'ZFS ' . $this->a['layout'])
			. ', swap ' . ($this->a['swap'] === 0 ? 'none' : $this->a['swap'] . ' MiB' . ($this->a['encrypt_swap'] ?? false ? ', encrypted' : '')
			. ($this->a['mirror_swap'] ?? false ? ', mirrored' : '')));
		$this->t->say('  Protection  ' . ($this->a['encrypt'] ?? false ? 'GELI encryption, the passphrase is asked at every boot' : 'no disk encryption')
			. ', boot scheme ' . ($this->a['scheme'] ?? 'auto'));
		if ($s === null) {
			$this->t->say('  Settings    restored from the saved configuration of ' . InstallConfiguration::restoredName($this->restoreXml));
			$this->t->say('  Console     ' . $this->a['console']);
			$this->t->say("\nEverything on the chosen disks will be erased. Network devices in the saved settings must exist on this machine.");
			$answer = $this->t->ask('Type ' . self::CONFIRM . ' to install, or back to change something');
			return $answer === self::CONFIRM ? 'next' : 'back';
		}
		$this->t->say("  Name        {$s['hostname']}.{$s['domain']}, time zone {$s['timezone']}");
		$single = $s['lan'] === null;
		$uplink = $s['wan']['mode'] === 'dhcp' ? 'DHCP' : "{$s['wan']['address']}/{$s['wan']['prefix']}"
			. ($s['wan']['gateway'] === null ? ', no gateway' : " via {$s['wan']['gateway']}");
		$this->t->say(($single ? '  Interface   ' : '  WAN         ') . "{$s['wan']['device']} $uplink");
		if (!$single) {
			$this->t->say("  LAN         {$s['lan']['device']} {$s['lan']['address']}/{$s['lan']['prefix']}"
				. ($s['lan']['dhcp'] ? ", DHCP {$s['lan']['from']} to {$s['lan']['to']}" : ', no DHCP'));
		}
		$address = $single ? $s['wan']['address'] : $s['lan']['address'];
		$this->t->say('  Web UI      ' . ($s['webui']['mode'] !== 'enabled' ? 'off'
			: 'https://' . ($address ?? 'the DHCP address') . ":{$s['webui']['port']}/"));
		$this->t->say('  Console     ' . $this->a['console']);
		$this->t->say("\nEverything on the chosen disks will be erased.");
		$answer = $this->t->ask('Type ' . self::CONFIRM . ' to install, or back to change something');
		if ($answer === null) {
			return 'back';
		}
		return $answer === self::CONFIRM ? 'next' : 'back';
	}

	/** @return array<string, mixed> */
	private function settings(): array {
		$nics = $this->probe->nics();
		$settings = ['version' => FirstBootSettings::VERSION] + ($this->a['identity'] ?? ['hostname' => 'FreeSense', 'domain' => 'home.arpa', 'timezone' => 'Etc/UTC', 'dns' => []]);
		$settings['wan'] = $this->a['wan'] ?? ['device' => $nics[0]];
		// With one device the earlier answers are checked as a single appliance; the LAN step still has to choose it.
		$settings['lan'] = array_key_exists('lan', $this->a) ? $this->a['lan']
			: ($this->oneDevice() ? null : ['device' => $nics[1], 'address' => '192.168.1.1', 'prefix' => 24]);
		$settings['webui'] = $this->a['webui'] ?? ['mode' => 'enabled', 'port' => 443];
		// The summary and the file carry the pool the DHCP range resolved to, so show the defaults the installer will use.
		$full = FirstBootSettings::fromArray($settings);
		return json_decode($full->toJson(), true, 8, JSON_THROW_ON_ERROR);
	}

	private function oneDevice(): bool {
		return count($this->probe->nics()) === 1;
	}

	private function single(): bool {
		return $this->oneDevice() || (array_key_exists('lan', $this->a) && $this->a['lan'] === null);
	}

	private function validSettings(): bool {
		try {
			$this->settings();
			return true;
		} catch (InvalidArgumentException $error) {
			$this->t->say($error->getMessage());
			return false;
		}
	}

	private function storageRequest(int $swap): StorageRequest {
		$disks = $this->probe->disks();
		$sizes = [];
		foreach ($this->a['disks'] as $name) {
			$sizes[$name] = $disks[$name]['bytes'] ?? throw new RuntimeException("Disk $name disappeared.");
		}
		$scheme = $this->a['scheme'] ?? 'auto';
		return new StorageRequest($sizes, $scheme === 'auto' ? $this->probe->firmware() : $scheme, $this->a['filesystem'], $this->a['layout'], $swap,
			$this->a['pool'] ?? 'FreeSense', $this->a['encrypt'] ?? false, $this->a['passphrase'] ?? null, $this->a['encrypt_swap'] ?? false,
			$this->a['mirror_swap'] ?? false, $this->a['force_4k'] ?? true, $this->a['esp'] ?? StorageRequest::DEFAULT_ESP_MEBIBYTES);
	}
}
