<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DomainException;
use FreeSense\Firewall\Packages\PackageHookDeclaration;
use FreeSense\Firewall\Packages\PackageHookSettings;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The pf rules that enabled Optional Packages may ask for (see planning/package-pf-hook.md). The compiler turns a package's
 * declaration (PackageHookDeclaration) and the operator's choices (PackageHookSettings) into three bounded kinds of text:
 *
 * - blocks: `block drop in|out quick` rules that refer to the package's persistent tables, placed right after the anti-lockout
 *   and neighbour permits and before the reserved-network blocks, the captive portal and every user rule;
 * - redirects: `rdr` rules for chosen ports on chosen internal interfaces to a loopback listener, after the operator's own
 *   port forwards, tagged so that only redirected packets match the pass rule that follows them;
 * - passes: one non-quick pass per redirect and interface for the tagged packets, before the user rules so a user rule decides.
 *
 * The tables are externally owned like `sshguard` (FsFilterRuntime): the engine only creates them empty after a load and never
 * loads, flushes or removes their members; the package fills them through `freesense-pf-table` (PackageTables). A package
 * never supplies rule text. Pure: the input is the journaled form, and every name is derived from it again on load.
 */
final readonly class PackageHook {
	public const int MAX_PACKAGES = 16;
	/** Where the installed packages' registrations are read from (a test points FREESENSE_PACKAGE_PREFIX at its own tree). */
	public const string PREFIX = '/usr/local';

	/**
	 * @param array{packages:array<string,array{blocks:list<array{table:string,direction:string,family:string}>,redirects:array<string,array{protocol:string,ports:list<int>,family:string,to_port:int,devices:list<string>}>}>} $input
	 */
	private function __construct(public array $input) {}

	/** The hooks of the installed, enabled packages, or null when there are none (the policy is then unchanged). */
	public static function fromDocument(DOMDocument $doc, ?string $prefix = null): ?self {
		$prefix ??= getenv('FREESENSE_PACKAGE_PREFIX') ?: self::PREFIX;
		$settings = PackageHookSettings::fromDocument($doc)->packages;
		if ($settings === []) return null;
		$installed = array_filter(PackageRegistration::installed($prefix), static fn(PackageRegistration $item): bool => $item->pfHook !== null);
		$bindings = null;
		$packages = [];
		foreach ($settings as $id => $choice) {
			if (!$choice['enable']) continue;
			// An enabled package whose registration is missing or damaged keeps the declaration it had when the operator saved its choices:
			// its block rules stay in force until the operator turns the hook off or removes it. Dropping them would lift a block silently.
			$declaration = isset($installed[$id]) ? $installed[$id]->pfHook : ($choice['declaration'] ?? throw new DomainException(
				"The package $id has its firewall hook enabled but is not registered, and no earlier declaration is saved. Reinstall the package or turn its firewall hook off."));
			$redirects = [];
			foreach ($choice['redirects'] as $redirect => $roles) {
				if (!isset($declaration['redirects'][$redirect])) {
					throw new InvalidArgumentException("The package $id no longer declares the redirect $redirect. Review its firewall settings.");
				}
				$bindings ??= InterfaceBinding::selectableInternalBindings($doc);
				$devices = [];
				foreach ($roles as $role) {
					if (!isset($bindings[$role])) {
						throw new InvalidArgumentException("The interface $role chosen for the $id redirect $redirect is not available. Review its firewall settings.");
					}
					$devices[] = $bindings[$role]->device;
				}
				$devices = array_values(array_unique($devices));
				sort($devices, SORT_STRING);
				$redirects[$redirect] = $declaration['redirects'][$redirect] + ['devices' => $devices];
			}
			if ($declaration['blocks'] === [] && $redirects === []) continue;
			$packages[$id] = ['blocks' => $declaration['blocks'], 'redirects' => $redirects];
		}
		return $packages === [] ? null : self::fromInput(['packages' => $packages]);
	}

	/**
	 * @return list<string> the enabled packages whose firewall hook runs from the saved declaration because the package is not registered:
	 *                      shown to the operator with the activation state (ApplyChanges::status)
	 */
	public static function unregistered(DOMDocument $doc, ?string $prefix = null): array {
		$prefix ??= getenv('FREESENSE_PACKAGE_PREFIX') ?: self::PREFIX;
		$installed = array_filter(PackageRegistration::installed($prefix), static fn(PackageRegistration $item): bool => $item->pfHook !== null);
		$missing = [];
		foreach (PackageHookSettings::fromDocument($doc)->packages as $id => $choice) {
			if ($choice['enable'] && !isset($installed[$id])) $missing[] = (string)$id;
		}
		return $missing;
	}

	public static function fromInput(mixed $input): self {
		$packages = is_array($input) && array_keys($input) === ['packages'] ? $input['packages'] : null;
		if (!is_array($packages) || $packages === [] || array_is_list($packages) || count($packages) > self::MAX_PACKAGES) {
			throw new InvalidArgumentException('Invalid saved package firewall hook.');
		}
		$clean = [];
		foreach ($packages as $id => $package) {
			$id = (string)$id;
			if (!PackageHookDeclaration::validPackageId($id) || !is_array($package) || array_keys($package) !== ['blocks', 'redirects']
				|| !is_array($package['blocks']) || !is_array($package['redirects'])) {
				throw new InvalidArgumentException('Invalid saved package firewall hook.');
			}
			$redirects = [];
			foreach ($package['redirects'] as $redirect => $row) {
				$devices = is_array($row) ? ($row['devices'] ?? null) : null;
				if (!is_array($devices) || !array_is_list($devices) || $devices === [] || count($devices) > PackageHookSettings::MAX_INTERFACES
					|| array_any($devices, static fn(mixed $device): bool => !is_string($device) || !InterfaceBinding::validDevice($device))) {
					throw new InvalidArgumentException('Invalid saved package redirect interfaces.');
				}
				if (array_diff(array_keys($row), ['protocol', 'ports', 'family', 'to_port', 'devices']) !== []) {
					throw new InvalidArgumentException('Invalid saved package redirect.');
				}
				unset($row['devices']);
				$redirects[(string)$redirect] = $row + ['devices' => $devices];
			}
			// The grammar of the declaration is the grammar of the journal: one validator, and a tampered entry cannot be a rule.
			if (!array_is_list($package['blocks']) || array_any($package['blocks'], static fn(mixed $block): bool => !is_array($block) || !is_string($block['table'] ?? null))) {
				throw new InvalidArgumentException('Invalid saved package block.');
			}
			$tables = array_fill_keys(array_column($package['blocks'], 'table'), 1);
			$declaration = PackageHookDeclaration::parse($id, ['tables' => array_map(static fn(): array => [], $tables),
				'blocks' => $package['blocks'], 'redirects' => array_map(static function (array $row): array {
					unset($row['devices']);
					return ['protocol' => $row['protocol'] ?? null, 'ports' => $row['ports'] ?? null, 'family' => $row['family'] ?? null,
						'toPort' => $row['to_port'] ?? null];
				}, $redirects)]);
			$rows = [];
			foreach ($declaration['redirects'] as $redirect => $row) {
				$devices = $redirects[$redirect]['devices'];
				sort($devices, SORT_STRING);
				if (array_values(array_unique($devices)) !== $devices) throw new InvalidArgumentException('Invalid saved package redirect interfaces.');
				$rows[$redirect] = $row + ['devices' => $devices];
			}
			$clean[$id] = ['blocks' => $declaration['blocks'], 'redirects' => $rows];
		}
		ksort($clean, SORT_STRING);
		$claimed = [];
		foreach ($clean as $id => $package) {
			foreach ($package['redirects'] as $row) {
				foreach ($row['devices'] as $device) {
					foreach ($row['ports'] as $port) {
						$key = "$device/{$row['family']}/{$row['protocol']}/$port";
						if (isset($claimed[$key])) throw new InvalidArgumentException("Two package redirects take the same port on $device. Choose other interfaces or ports.");
						$claimed[$key] = $id;
					}
				}
			}
		}
		return new self(['packages' => $clean]);
	}

	/** @return list<string> the kernel names of every table the blocks refer to */
	public function tables(): array {
		$names = [];
		foreach ($this->input['packages'] as $id => $package) {
			foreach ($package['blocks'] as $block) $names[PackageHookDeclaration::tableName($id, $block['table'])] = true;
		}
		return array_keys($names);
	}

	/** The block rules, in declaration order per package. */
	public function blocks(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$log = $logging->block ? ' log' : '';
		$text = '';
		foreach ($this->input['packages'] as $id => $package) {
			foreach ($package['blocks'] as ['table' => $table, 'direction' => $direction, 'family' => $family]) {
				$name = '<' . PackageHookDeclaration::tableName($id, $table) . '>';
				$af = $family === 'any' ? '' : " $family";
				foreach ($direction === 'both' ? ['in', 'out'] : [$direction] as $way) {
					$match = $way === 'in' ? "from $name to any" : "from any to $name";
					$text .= "block drop $way$log quick$af $match label \"" . PackageHookDeclaration::label($id, $table, $way) . "\"\n";
				}
			}
		}
		return $text;
	}

	/** The redirects; traffic to the firewall's own address on the interface is never redirected. */
	public function redirects(): string {
		$text = '';
		foreach ($this->each() as [$id, $redirect, $row, $device]) {
			$text .= "rdr on $device {$row['family']} proto {$row['protocol']} from any to ! ($device) port " . self::ports($row['ports'])
				. ' tag ' . PackageHookDeclaration::tag($id, $redirect) . ' -> ' . ($row['family'] === 'inet' ? '127.0.0.1' : '::1')
				. " port {$row['to_port']}\n";
		}
		return $text;
	}

	/** The permits for the redirected packets: only a packet that the redirect tagged and that now addresses the listener. */
	public function passes(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$log = $logging->passModifier();
		$text = '';
		foreach ($this->each() as [$id, $redirect, $row, $device]) {
			$text .= "pass in$log on $device {$row['family']} proto {$row['protocol']} from any to " . ($row['family'] === 'inet' ? '127.0.0.1' : '::1')
				. " port {$row['to_port']} tagged " . PackageHookDeclaration::tag($id, $redirect) . " keep state label \""
				. PackageHookDeclaration::label($id, $redirect) . "\"\n";
		}
		return $text;
	}

	/** @return list<array{string,string,array,string}> package, redirect, definition and device of every redirect line */
	private function each(): array {
		$rows = [];
		foreach ($this->input['packages'] as $id => $package) {
			foreach ($package['redirects'] as $redirect => $row) {
				foreach ($row['devices'] as $device) $rows[] = [$id, $redirect, $row, $device];
			}
		}
		return $rows;
	}

	private static function ports(array $ports): string {
		return count($ports) === 1 ? (string)$ports[0] : '{ ' . implode(' ', $ports) . ' }';
	}

	/** PF expands a redirect's destination port list into one kernel rule per port. */
	public function nativeRedirectCount(): int {
		$count = 0;
		foreach ($this->input['packages'] as $package) {
			foreach ($package['redirects'] as $row) {
				$count += count($row['devices']) * count($row['ports']);
			}
		}
		return $count;
	}

	public function requireDevices(array $devices): void {
		foreach ($this->each() as [, , , $device]) {
			if (!isset($devices[$device])) throw new DomainException("The interface $device of a package redirect is absent.");
		}
	}

	/** The saved choices must still resolve to the journaled interfaces before a replay. */
	public static function requireAssignments(DOMDocument $doc, ?self $confirmed): void {
		if (self::fromDocument($doc)?->input !== $confirmed?->input) {
			throw new DomainException('The package firewall hooks changed. Review the firewall policy again.');
		}
	}
}
