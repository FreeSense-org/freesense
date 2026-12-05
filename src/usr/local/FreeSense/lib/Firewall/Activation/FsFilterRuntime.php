<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Firewall\Automatic\BogonTables;
use FreeSense\Firewall\Automatic\CaptivePortalPolicy;
use FreeSense\Firewall\Automatic\LoginProtection;
use FreeSense\Firewall\Automatic\ServicePermits;
use FreeSense\Firewall\Diagnostics\PfTables;
use FreeSense\Firewall\FilterLog\FilterLogService;
use FreeSense\Firewall\Nat\ReflectionProxy;
use FreeSense\Firewall\RuleOptions;
use DomainException;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\PfFacts;
use FreeSense\Firewall\Packages\PackageHookDeclaration;
use FreeSense\Firewall\Shaper\ShaperRuntime;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Packages\WireGuard\WireGuardDevice;
use LogicException;
use RuntimeException;

/* Verify top-level filter rules, translations and tables in the calling FreeBSD network stack. */
final class FsFilterRuntime implements FsFirewallBackend {
	private const int MAX_BYTES = 65536;
	/**
	 * Top-level tables another owner fills at run time. The engine does not refuse a policy because they exist, never
	 * declares, loads, flushes or removes them, and leaves their flags and members out of its readback (drift check).
	 * `sshguard`: login protection, filled by sshguard through sshg-fw-pf (LoginProtection).
	 */
	/** Tables whose members are owned elsewhere: sshguard's blocks and the downloaded bogon lists (BogonTables). */
	public const array EXTERNAL_TABLES = [LoginProtection::TABLE, BogonTables::TABLE4, BogonTables::TABLE6, RuleOptions::OVERLOAD_TABLE];

	public function __construct(private readonly FsFilterSyntax $syntax = new FsFilterSyntax(), private readonly PfFacts $facts = new SystemInfo()) {}

	public function retireLeaseStates(SavedCandidate $previous, array $effectiveNative): void {
		$label = $previous->leaseLabel;
		if ($previous->leaseClosed || $label === null || !preg_match('/\Afs12_lease_[0-9a-f]{32}\z/D', $label)
			|| ($effectiveNative['enabled'] ?? false) !== true) {
			throw new LogicException('State retirement requires a reviewed open lease generation and an enabled replacement.');
		}
		if (!FsFilterFingerprint::same($this->inspect(), $effectiveNative)
			|| str_contains($this->run(['-s', 'rules'], FsFilterSyntax::MAX_RULE_BYTES), 'label "' . $label . '"')) {
			throw new DomainException('The replacement firewall must be active and must no longer create states for the old lease.');
		}
		self::removeLabeledStates($label);
		if (self::removeLabeledStates($label) !== 0 || !FsFilterFingerprint::same($this->inspect(), $effectiveNative)) {
			throw new RuntimeException('Could not verify retirement of the old lease states under the replacement firewall.');
		}
	}

	public function retireScheduleStates(string $label): int {
		if (preg_match('/\Afs_sched_[0-9a-f]{16}\z/D', $label) !== 1) {
			throw new LogicException('State retirement requires the label of a schedule.');
		}
		// -M also ends the states of the same connections on the other interfaces.
		return self::removeLabeledStates($label, ['-M']);
	}

	/** End the states of one described rule (the rule list's "kill states"). */
	public static function endRuleStates(string $label): int {
		if (PHP_OS !== 'FreeBSD' || !str_starts_with($label, 'descr=') || strlen($label) > 63) {
			throw new RuntimeException('Ending rule states requires FreeBSD and the label of a described rule.');
		}
		return self::removeLabeledStates($label);
	}

	/** FreeBSD pfctl writes the kernel's exact-match count to stderr; quiet mode suppresses the receipt. */
	private static function removeLabeledStates(string $label, array $options = []): int {
		$process = proc_open(['/sbin/pfctl', ...$options, '-k', 'label', '-k', $label], [
			0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['pipe', 'w'],
		], $pipes, env_vars: ['LC_ALL' => 'C']);
		if ($process === false) {
			throw new RuntimeException('Could not start native lease state retirement.');
		}
		try {
			$count = stream_get_contents($pipes[2], 128);
		} finally {
			fclose($pipes[2]);
			$status = proc_close($process);
		}
		if ($status !== 0 || !is_string($count) || !preg_match('/\Akilled (0|[1-9][0-9]{0,9}) states\n\z/D', $count, $match)) {
			throw new RuntimeException('The native firewall did not confirm the number of retired lease states.');
		}
		return (int)$match[1];
	}

	public function inspect(): array {
		if (PHP_OS !== 'FreeBSD' || !is_executable('/sbin/pfctl') || !file_exists('/dev/pf')) {
			throw new RuntimeException('A native FreeBSD PF device is required.');
		}
		$before = $this->status();
		$readback = $this->readback($before['enabled']);
		if (!FsFilterFingerprint::same($readback, $this->readback($before['enabled'])) || $before !== $this->status()) {
			throw new DomainException('PF changed during native readback.');
		}
		return $readback;
	}

	private function readback(bool $enabled): array {
		// The only anchors FreeSense itself calls: `openvpn/*`, the per-user rules of RADIUS-authenticated OpenVPN clients
		// (OpenVpnPolicy, Vpn\OpenVpn\ClientSessions), and `miniupnpd`, the port mappings of the UPnP daemon (ServicePermits).
		// Their contents follow the connected clients, not the confirmed policy.
		$external = array_filter($this->facts->pfAnchors(), static fn(string $name): bool => $name !== 'openvpn' && !str_starts_with($name, 'openvpn/')
			&& $name !== ServicePermits::UPNP_ANCHOR && !str_starts_with($name, ServicePermits::UPNP_ANCHOR . '/')
			// The captive portal's per client anchors (CaptivePortalPolicy); inert unless the Ethernet rules call them.
			&& preg_match(CaptivePortalPolicy::ANCHOR, $name) !== 1);
		$ethernet = $external === [] ? $this->facts->pfEthernet() : [];
		if ($external !== [] || !self::ownEthernet($ethernet)) {
			throw new DomainException('Cannot own PF while external anchors, tables, Ethernet or queue rules exist.');
		}
		foreach ($this->facts->pfInterfaces() as $interface) {
			if (in_array('skip', $interface['flags'] ?? [], true)) {
				throw new DomainException('Cannot own PF while an interface bypasses filtering.');
			}
		}
		$filter = $this->run(['-s', 'rules'], FsFilterSyntax::MAX_RULE_BYTES);
		$nat = $this->run(['-s', 'nat'], FsFilterSyntax::MAX_RULE_BYTES);
		$tables = [];
		$total = 0;
		foreach ($this->tableFlags() as $name => $flags) {
			$tables[$name] = $this->table($name, $flags, $total);
		}
		$track = array_values(array_filter($this->facts->pfTimeouts(), static fn(array $row): bool => $row['name'] === 'src.track' && $row['unit'] === 'seconds'));
		if (count($track) !== 1) {
			throw new RuntimeException('The native PF source tracking timeout was not reported exactly once.');
		}
		return self::snapshot($enabled, $filter, $nat, $tables, GatewayLoadBalancing::parseTimeout((string)$track[0]['value']), $ethernet);
	}

	/** Only the captive portal writes Ethernet rules: its labelled passes and its anchor calls. */
	private static function ownEthernet(array $rows): bool {
		return array_all($rows, static fn(array $row): bool => ($row['anchor'] ?? '') === ''
			? preg_match(CaptivePortalPolicy::LABEL, (string)($row['labels'][0] ?? '')) === 1
			: preg_match(CaptivePortalPolicy::ANCHOR, FsFilterFingerprint::anchorName((string)$row['anchor'])) === 1);
	}

	private function tableFlags(): array {
		$listing = $this->facts->pfTables();
		// A completed load can briefly retain both bounded old and new table sets.
		if (count($listing) > 2 * AddressAliases::MAX_ALIASES) {
			throw new DomainException('Native PF table count exceeds the managed limit.');
		}
		$tables = [];
		foreach ($listing as $row) {
			$name = $row['name'] ?? null;
			if (is_string($name) && ($row['anchor'] ?? '') === '' && (in_array($name, self::EXTERNAL_TABLES, true) || UrlTables::ownTable($name) || PackageHookDeclaration::ownTable($name))) continue;
			// Allowed hostname tables inside the captive portal's anchors.
			if (preg_match(CaptivePortalPolicy::ANCHOR, (string)($row['anchor'] ?? '')) === 1) continue;
			if (!is_string($name) || ($row['anchor'] ?? '') !== '' || !FsFilterFingerprint::nativeName($name) || isset($tables[$name])) {
				throw new DomainException('Cannot own PF while external anchors, tables or unrecognized table records exist.');
			}
			$tables[$name] = PfTables::flagText($row);
		}
		ksort($tables, SORT_STRING);
		return $tables;
	}

	private function table(string $name, string $flags, int &$total): array {
		$rows = array_map(PfTables::memberText(...), $this->facts->pfTable($name));
		$total += count($rows);
		if (count($rows) > AddressAliases::MAX_RESOLVED_MEMBERS || $total > 2 * AddressAliases::MAX_RESOLVED_MEMBERS) {
			throw new DomainException('Native PF table membership exceeds the managed limit.');
		}
		return ['flags' => $flags, 'members_sha256' => FsFilterFingerprint::members($rows)];
	}

	public function withPrepared(SavedCandidate $candidate, callable $operation): mixed {
		return $this->prepare($candidate, $operation, null);
	}

	public function withPreparedWithdrawal(SavedCandidate $approvedOpen, array $expectedOpen, callable $operation): mixed {
		if ($approvedOpen->leaseClosed || $approvedOpen->leaseLabel === null || ($expectedOpen['enabled'] ?? false) !== true) {
			throw new LogicException('A live withdrawal requires a confirmed open DHCP-return generation.');
		}
		$known = $this->syntax->staged($approvedOpen->text, fn(string $path): array => $this->canonical($approvedOpen, $path));
		if (!FsFilterFingerprint::same($known, $expectedOpen) || !FsFilterFingerprint::same($this->inspect(), $known)) {
			throw new DomainException('The running firewall differs from the approved open lease generation.');
		}
		return $this->prepare($approvedOpen->closedLeasePolicy(), $operation, $known);
	}

	private function prepare(SavedCandidate $candidate, callable $operation, ?array $openPredecessor): mixed {
		if ($openPredecessor === null) {
			$this->requireDevices($candidate);
		}
		return $this->syntax->staged($candidate->text, function (string $path) use ($candidate, $operation, $openPredecessor): mixed {
			$wanted = $this->canonical($candidate, $path);
			if ($candidate->shaper !== null && $candidate->shaper->altq !== []) {
				// The queue statements are not part of the -R -N parse: check them before anything is loaded.
				$this->syntax->queues($path);
			}
			$open = true;
			$load = function (array $expectedBefore, bool $enable = false, ?array $predecessor = null) use ($path, $candidate, $wanted, $openPredecessor, &$open): array {
				if (!$open) {
					throw new LogicException('This PF preparation is closed.');
				}
				$open = false;
				if ($openPredecessor !== null) {
					if ($enable || !FsFilterFingerprint::same($openPredecessor, $expectedBefore)) {
						throw new DomainException('A live withdrawal cannot replace another policy or enable filtering.');
					}
				} else {
					$this->requireDevices($candidate);
					if ($candidate->logging->block || $candidate->logging->pass || array_any($candidate->rules, static fn(array $rule): bool => $rule['log'] ?? false)) {
						FilterLogService::requireTap();
					}
				}
				if ($candidate->urlTables() !== []) {
					$this->preloadUrlTables($candidate);
				}
				// Establish the externally managed tables before activating rules that rely on them.
				foreach ($candidate->packageHook?->tables() ?? [] as $table) {
					$this->run(['-t', $table, '-T', 'add']);
				}
				// Limiters and ALTQ queues exist before the rules that name them; the PF fingerprint covers rules only.
				$shaping = new ShaperRuntime($this->facts);
				$shaping->prepare($candidate->shaper, $candidate->schedules?->open ?? [], $path);
				$loaded = $this->load($path, $wanted, $expectedBefore, $enable, $predecessor);
				$shaping->retire($candidate->shaper);
				if ($candidate->loginProtection !== null) {
					try {
						$this->run(LoginProtection::CREATE_TABLE);
					} catch (\RuntimeException $error) {
						syslog(LOG_ERR, 'FreeSense firewall: login protection has no sshguard table: ' . $error->getMessage());
					}
				}
				// A table that rules only reference is inactive; creating it keeps the blocked hosts across rule changes.
				if (str_contains($candidate->text, '<' . RuleOptions::OVERLOAD_TABLE . '>')) {
					try {
						$this->run(['-t', RuleOptions::OVERLOAD_TABLE, '-T', 'add']);
					} catch (\RuntimeException $error) {
						syslog(LOG_ERR, 'FreeSense firewall: the connection rate table was not created: ' . $error->getMessage());
					}
				}
				// The referenced bogon tables start empty: fill them from the lists right away, so the blocks are enforced.
				if ($candidate->host?->bogonTables() !== []) {
					try {
						(new BogonTables())->loadFor($candidate->host);
					} catch (\RuntimeException | \InvalidArgumentException $error) {
						syslog(LOG_ERR, 'FreeSense firewall: bogon networks are not enforced: ' . $error->getMessage());
					}
				}
				// The NAT + Proxy relays follow the loaded redirects; without them only reflected connections fail.
				try {
					(new ReflectionProxy())->reconcile($candidate->proxyListeners(), $candidate->pfOptions->reflection->timeout);
				} catch (\RuntimeException $error) {
					syslog(LOG_ERR, 'FreeSense firewall: the NAT reflection proxy is not running: ' . $error->getMessage());
				}
				// URL alias tables likewise: fill them from the last good lists.
				foreach ($candidate->urlTables() as $alias) {
					try {
						(new UrlTables())->load($alias);
					} catch (\RuntimeException $error) {
						syslog(LOG_ERR, 'FreeSense firewall: ' . $error->getMessage());
					}
				}
				return $loaded;
			};
			try {
				return $operation($wanted, $load);
			} finally {
				$open = false;
			}
		});
	}

	/** The URL alias tables are filled before the rules that use them; the table entry limit has to be in force for that. */
	private function preloadUrlTables(SavedCandidate $candidate): void {
		if (preg_match('/^set limit table-entries [0-9]+$/m', $candidate->text, $limit) === 1) {
			try {
				$this->syntax->staged($limit[0] . "\n", fn(string $file): string => $this->run(['-m', '-O', '-f', $file]));
			} catch (RuntimeException $error) {
				syslog(LOG_ERR, 'FreeSense firewall: the table entry limit was not applied: ' . $error->getMessage());
			}
		}
		try {
			(new UrlTables())->preload($candidate->urlTables(), $candidate->openInversions());
		} catch (RuntimeException $error) {
			syslog(LOG_ERR, 'FreeSense firewall: ' . $error->getMessage());
			throw new DomainException($error->getMessage());
		}
	}

	private function load(string $path, array $wanted, array $expectedBefore, bool $enable, ?array $predecessor): array {
		$before = $this->inspect();
		if (count($expectedBefore) !== count($before) || array_diff_key($before, $expectedBefore)
			|| !FsFilterFingerprint::same($expectedBefore, $before)) {
			throw new DomainException('Native PF no longer matches the expected prior configuration.');
		}
		$loaded = $wanted;
		$loaded['enabled'] = $before['enabled'];
		$priorSeconds = $before['source_tracking_timeout'] ?? 0;
		$seconds = $wanted['source_tracking_timeout'] ?? 0;
		$rulesLoaded = FsFilterFingerprint::withTimeout($loaded, $priorSeconds);
		$owned = $predecessor['tables'] ?? [];
		$retired = FsFilterFingerprint::remaining($before, $rulesLoaded, $owned);
		$virgin = !$before['enabled'] && $before['empty'];
		// A confirmed generation with filtering disabled rests with PF off: it may be replaced like a loaded one.
		$resting = $predecessor !== null && !$predecessor['enabled'] && FsFilterFingerprint::same($before, $predecessor);
		if (!$before['enabled'] && (!$enable || (!$virgin && !$resting && $retired === null))) {
			throw new DomainException('PF bootstrap requires an explicitly authorized empty or matching disabled configuration.');
		}
		if ($retired === null) {
			if (isset($before['tables']) && ($predecessor === null || (!FsFilterFingerprint::same($before, $predecessor)
				&& !FsFilterFingerprint::afterRefusal($before, $predecessor)))) {
				throw new DomainException('PF table ownership is not confirmed by the preceding generation.');
			}
			// Replace only filter, translation and, when required, declared top-level tables. Retain states.
			$tables = isset($wanted['tables']) || isset($before['tables']);
			if (isset($wanted['ether_sha256']) || isset($before['ether_sha256'])) {
				$this->loadWithEthernet($path);
			} else {
				$this->run(['-R', '-N', ...($tables ? ['-T', 'load'] : []), '-o', 'none', '-f', $path]);
			}
			$retired = FsFilterFingerprint::remaining($this->inspect(), $rulesLoaded, $owned);
			if ($retired === null) {
				throw new RuntimeException('PF load has unconfirmed native readback.');
			}
		}
		if ($retired !== []) {
			$this->retire($retired, $rulesLoaded);
		}
		// The global options of System > Advanced > Firewall & NAT (limits, optimization, timeouts, SYN cookies) are not part of the
		// -R/-N rule load: merge them with -m -O so unrelated global settings stay. src.track has its own confirmed step below.
		if (preg_match_all('/^set (?!timeout src\.track )[^\n]*$/m', (string)@file_get_contents($path), $options) > 0) {
			try {
				$this->syntax->staged(implode("\n", $options[0]) . "\n", fn(string $file): string => $this->run(['-m', '-O', '-f', $file]));
			} catch (RuntimeException $error) {
				syslog(LOG_ERR, 'FreeSense firewall: the packet filter options were not applied: ' . $error->getMessage());
			}
		}
		if ($priorSeconds !== $seconds) {
			if (!FsFilterFingerprint::same($this->inspect(), $rulesLoaded)) {
				throw new DomainException('PF changed before applying the source tracking timeout.');
			}
			// -m keeps every other global PF option, including unrelated timeouts.
			$this->syntax->staged("set timeout src.track $seconds\n",
				fn(string $path): string => $this->run(['-m', '-O', '-f', $path]));
			if (!FsFilterFingerprint::same($this->inspect(), $loaded)) {
				throw new RuntimeException('PF did not confirm the source tracking timeout.');
			}
		}
		if ($wanted['enabled']) {
			if (!$before['enabled']) {
				$this->run(['-e']);
			}
		} elseif ($before['enabled']) {
			// States would outlive the filter and block nothing; 1.2 turned PF off with them.
			$this->run(['-d']);
			$this->run(['-F', 'states']);
		}
		$verified = $this->inspect();
		if (!FsFilterFingerprint::same($verified, $wanted)) {
			throw new RuntimeException('PF activation has unconfirmed native readback.');
		}
		return $verified;
	}

	/**
	 * pfctl loads Ethernet rules only with a whole ruleset load. -m keeps every global option the text does not set; the source
	 * tracking timeout stays out so that its own confirmed step below applies it.
	 */
	private function loadWithEthernet(string $path): void {
		$text = (string)preg_replace('/^set timeout src\.track [^\n]*\n/m', '', (string)file_get_contents($path));
		$this->syntax->staged($text, fn(string $file): string => $this->run(['-m', '-o', 'none', '-f', $file]));
	}

	private function retire(array $retired, array $loaded): void {
		// PF has no compare-and-delete table ioctl. Recheck the exact owned table immediately before each removal.
		$known = ($loaded['tables'] ?? []) + $retired;
		foreach ($retired as $name => $fingerprint) {
			$flags = $this->tableFlags();
			if (array_diff_key($loaded['tables'] ?? [], $flags)) {
				throw new DomainException('A required PF table disappeared during retirement.');
			}
			foreach ($flags as $observed => $flag) {
				if (($known[$observed]['flags'] ?? null) !== $flag) {
					throw new DomainException('PF table ownership changed during retirement.');
				}
			}
			if (isset($flags[$name])) {
				$count = 0;
				if ($this->table($name, $flags[$name], $count) !== $fingerprint) {
					throw new DomainException('PF table membership changed during retirement.');
				}
				$this->run(['-t', $name, '-T', 'kill']);
			}
			unset($known[$name]);
		}
		if (!FsFilterFingerprint::same($this->inspect(), $loaded)) {
			throw new DomainException('PF table retirement has unconfirmed native readback.');
		}
	}

	private function status(): array {
		$status = $this->facts->pfStatus();
		$enabled = $status['running'] ?? null;
		$checksum = $status['checksum'] ?? null;
		$states = $status['states'] ?? null;
		if (!is_bool($enabled) || !is_string($checksum) || preg_match('/\A0x[0-9a-f]{32}\z/D', $checksum) !== 1
			|| !is_int($states) || $states < 0) {
			throw new RuntimeException('Unrecognized native PF status.');
		}
		if (!$enabled && $states !== 0) {
			throw new DomainException('Cannot bootstrap disabled PF with existing states.');
		}
		return ['enabled' => $enabled, 'checksum' => $checksum];
	}

	private static function snapshot(bool $enabled, string $filter, string $nat, array $tables, int $seconds, array $ethernet = []): array {
		return ['enabled' => $enabled, 'filter_sha256' => hash('sha256', $filter),
			'nat_sha256' => hash('sha256', $nat), 'empty' => $filter === '' && $nat === '' && $tables === [] && $seconds === 0 && $ethernet === []]
			+ ($seconds === 0 ? [] : ['source_tracking_timeout' => $seconds])
			+ ($tables === [] ? [] : ['tables' => $tables])
			+ ($ethernet === [] ? [] : ['ether_sha256' => FsFilterFingerprint::ethernet($ethernet)]);
	}

	/** How many lines PF's verbose parser prints for a candidate: not its comments, nor the global options handled apart. */
	public static function canonicalLineCount(SavedCandidate $candidate): int {
		$options = preg_match_all('/^set (?!timeout src\.track )[^\n]*$/m', $candidate->text);
		$hook = $candidate->packageHook;
		$expandedPorts = $hook === null ? 0 : $hook->nativeRedirectCount() - substr_count($hook->redirects(), "\n");
		return substr_count($candidate->text, "\n") + $expandedPorts - $options - (int)($candidate->gatewayRoutes !== null)
			- (int)($candidate->hostnames !== null) - (int)($candidate->sourceTrackingTimeout > 0) - (int)$candidate->logging->pass
			- (int)($candidate->schedules !== null)
			// Queue statements and the limiter digest are not part of the parser's -R -N output either.
			- substr_count($candidate->shaper?->altq() ?? '', "\n") - (int)($candidate->shaper !== null)
			// Ethernet rules load with the whole ruleset but are not part of the parser's -R -N output.
			- substr_count($candidate->portal?->ether() ?? '', "\n");
	}

	private function canonical(SavedCandidate $candidate, string $path): array {
		$compiled = $this->syntax->canonical($path, $candidate->tables !== []);
		// Global options (`set limit ...`, `set optimization ...`) come first; PF's verbose output repeats those it applies. They are
		// not part of the rule streams that the readback fingerprints, so they stay out of the comparison.
		$compiled = preg_replace('/\A(?:set [^\n]*\n)+/', '', $compiled) ?? $compiled;
		$expectedLines = self::canonicalLineCount($candidate);
		if (!str_ends_with($compiled, "\n") || substr_count($compiled, "\n") !== $expectedLines) {
			throw new RuntimeException('The native PF parser did not return a complete canonical policy.');
		}
		$lines = explode("\n", substr($compiled, 0, -1));
		$index = 0;
		foreach ($candidate->tables as $name => $members) {
			// Native verbose output prints space-delimited, canonical addresses in declaration order.
			$declaration = "table <$name> const { " . implode(' ', $members) . ' }';
			if (($lines[$index++] ?? null) !== $declaration) {
				throw new RuntimeException('The native PF parser did not reproduce the declared table.');
			}
		}
		// PF reports outbound NAT first, followed by all redirects, in its separate -sn stream.
		$start = $index;
		// The UPnP translation anchor leads the `nat` rules.
		if ($candidate->services?->upnp() && !str_starts_with($lines[$index++] ?? '', 'nat-anchor ')) {
			throw new RuntimeException('The native PF parser did not return the UPnP translation anchor.');
		}
		foreach (explode("\n", rtrim($candidate->translation?->render() ?? '', "\n")) as $outbound) {
			if ($outbound !== '' && !str_starts_with($lines[$index++] ?? '', str_starts_with($outbound, 'no nat ') ? 'no nat ' : 'nat ')) {
				throw new RuntimeException('The native PF parser did not return the expected outbound translation sequence.');
			}
		}
		// The VPN translations (IPsec NAT/BINAT, OpenVPN and PPP server ranges) follow the outbound NAT in the text. PF groups every
		// `nat` before the redirects and every `binat` after them, so their nat lines come here and their binat lines with the 1:1 ones.
		$vpnNat = $vpnBinat = 0;
		foreach ([$candidate->ipsec?->translation(), $candidate->openvpn?->translation(), $candidate->pppServers?->translation()] as $extra) {
			foreach (explode("\n", rtrim($extra ?? '', "\n")) as $line) {
				if (str_starts_with($line, 'binat ')) $vpnBinat++;
				elseif ($line !== '') $vpnNat++;
			}
		}
		// NAT reflection adds translations and redirects of its own, which PF groups with the others of their kind.
		$reflected = ($candidate->forwards?->reflect($candidate->pfOptions->reflection) ?? '')
			. ($candidate->oneToOne?->reflect($candidate->pfOptions->reflection) ?? '');
		$vpnNat += preg_match_all('/^(?:no )?nat /m', $reflected);
		for ($i = 0; $i < $vpnNat; $i++) {
			if (!str_starts_with($lines[$index] ?? '', 'nat ') && !str_starts_with($lines[$index] ?? '', 'no nat ')) {
				throw new RuntimeException('The native PF parser did not return the expected VPN translation.');
			}
			$index++;
		}
		$redirects = substr_count($candidate->portal?->translation() ?? '', "\n") + substr_count($candidate->forwards?->redirects ?? '', "\n") + ($candidate->packageHook?->nativeRedirectCount() ?? 0) + preg_match_all('/^(?:no )?rdr /m', $reflected);
		for ($i = 0; $i < $redirects; $i++) {
			$line = $lines[$index++] ?? '';
			if (!str_starts_with($line, 'rdr ') && !str_starts_with($line, 'no rdr ')) {
				throw new RuntimeException('The native PF parser did not return the expected redirect.');
			}
		}
		if ($candidate->services?->upnp() && !str_starts_with($lines[$index++] ?? '', 'rdr-anchor ')) {
			throw new RuntimeException('The native PF parser did not return the UPnP redirect anchor.');
		}
		for ($i = 0; $i < $candidate->oneToOneLines + $vpnBinat; $i++) {
			if (!preg_match('/\A(?:no )?binat /', $lines[$index++] ?? '')) {
				throw new RuntimeException('The native PF parser did not reproduce the bidirectional translations.');
			}
		}
		for ($i = 0; $i < $candidate->tagGuards; $i++) {
			if (!str_starts_with($lines[$index++] ?? '', 'no binat ')) {
				throw new RuntimeException('The native PF parser did not return the packet classification guard.');
			}
		}
		if (($lines[$index] ?? null) !== $candidate->logging->deny()) {
			throw new RuntimeException('The native PF parser did not return the default deny.');
		}
		if (!str_starts_with($lines[$index + 1] ?? '', PolicyPreview::LOOPBACK)) {
			throw new RuntimeException('The native PF parser did not return the loopback pass.');
		}
		$nat = $index === $start ? '' : implode("\n", array_slice($lines, $start, $index - $start)) . "\n";
		// "Disable all packet filtering" (1.2 `pfctl -d`): the generation is loaded and its confirmed state is PF off.
		return self::snapshot(!$candidate->pfOptions->filterDisabled, implode("\n", array_slice($lines, $index)) . "\n", $nat, FsFilterFingerprint::tablesFor($candidate), $candidate->sourceTrackingTimeout,
			$candidate->portal?->etherRows() ?? []);
	}

	private function requireDevices(SavedCandidate $candidate): void {
		// A schedule switch that only withdraws permissions must not wait for an absent device (a PPP link that is down).
		if ($candidate->schedules?->restricts) return;
		$withdrawn = $candidate->leaseClosed ? $candidate->leaseTuple['device'] : null;
		$lan = $candidate->rules === [] ? $candidate->discovery?->lanDevice : $candidate->lanDevice;
		$wan = $candidate->translation?->device;
		$controlWan = $candidate->discovery?->wanDevice ?? $candidate->dhcpDevice;
		if ($lan !== null || $wan !== null || $controlWan !== null || $candidate->forwards !== null || $candidate->ingress !== null
			|| $candidate->management !== null || $candidate->oneToOne !== null || $candidate->packageHook !== null) {
			$collector = new SnapshotCollector();
			$interfaces = $collector->collect()->devices;
			if ($lan !== null && !isset($interfaces[$lan])) {
				throw new DomainException('The candidate LAN device is absent.');
			}
			if ($lan !== null && array_any($candidate->rules, static fn(array $rule): bool => !isset($rule['traffic']) && !isset($rule['interface']))) {
				InterfaceBinding::requireLinkFlags($interfaces, $lan);
			}
			if ($wan !== null && $wan !== $withdrawn && $candidate->translation->lacksAddress($interfaces, $candidate->dhcpDevice)) {
				throw new DomainException('Source NAT requires an observed WAN IPv4 address.');
			}
			if ($controlWan !== null && $controlWan !== $withdrawn && !isset($interfaces[$controlWan])) {
				throw new DomainException('The WAN device for the configured network service is absent.');
			}
			$candidate->groups?->requireDevices($interfaces);
			$candidate->forwards?->requireDevices($interfaces);
			$candidate->oneToOne?->requireDevices($interfaces);
			$candidate->multicast?->requireDevices($interfaces);
			$candidate->broadcast?->requireDevices($interfaces);
			$candidate->ingress?->requireDevices($interfaces, static function (): void {
				if (!class_exists(WireGuardDevice::class)) {
					throw new DomainException('The assigned tunnel requires its installed WireGuard provider.');
				}
				WireGuardDevice::requirePreparedIngress();
			}, $withdrawn);
			$candidate->management?->requireDevices($interfaces);
			$candidate->packageHook?->requireDevices($interfaces);
		}
	}

	private function run(array $args, int $maxBytes = self::MAX_BYTES): string {
		$result = CommandOutput::read(['/sbin/pfctl', '-q', ...$args], $maxBytes);
		if ($result->exitCode !== 0) {
			throw new RuntimeException("The native PF operation failed with status {$result->exitCode}.");
		}
		return $result->stdout;
	}
}
