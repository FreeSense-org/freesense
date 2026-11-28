<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use DOMDocument;
use DomainException;
use FreeSense\Validation\InvalidField;

/**
 * Owns the System Tunables rules. Saving validates against the safety rules and the running kernel and writes the
 * configuration only; Apply is a separate step that sets the values, verifies them by reading them back and records what
 * the kernel refused. Boot runs the same apply with defaults first and custom values last.
 */
final readonly class TunableService {
	private AppliedTunables $applied;
	private TunableBootGuard $guard;

	public function __construct(private SysctlKernel $kernel, private SysctlSafety $safety, private SysctlApplier $applier,
		private TunableDefaults $defaults, string $directory) {
		$this->applied = new AppliedTunables($directory);
		$this->guard = new TunableBootGuard($directory);
	}

	public static function standard(string $directory): self {
		$kernel = new SysctlKernel();
		return new self($kernel, new SysctlSafety(), new SysctlApplier($kernel), TunableDefaults::forThisMachine(), $directory);
	}

	/** @return array<string,mixed> the list page data */
	public function snapshot(DOMDocument $doc): array {
		$store = new TunableStore($doc);
		$catalog = new TunableCatalog($this->defaults, $store);
		$running = $this->kernel->readMany($catalog->names());
		$applied = $this->applied->read();
		return ['revision' => $store->revision(), 'rows' => $catalog->rows($running), 'maxCustom' => TunableStore::MAX_ITEMS,
			'pending' => ($applied['revision'] ?? null) !== $catalog->revision(),
			'failures' => $applied['failures'] ?? [], 'bootSkip' => $this->guard->skipReason(), 'kernelAvailable' => $running !== []];
	}

	/**
	 * @param string|null $id the row being edited: a custom item, or a built-in default (which then gains a custom entry)
	 * @return array{revision:string,id:string}
	 */
	public function save(DOMDocument $doc, string $revision, ?string $id, string $name, string $value, string $description, bool $acknowledged): array {
		$store = new TunableStore($doc);
		if (!hash_equals($store->revision(), $revision)) {
			throw new DomainException('The tunables changed. Refresh before saving.');
		}
		$tunable = new Tunable(TunableName::parse($name), TunableValue::parse($value), $description);
		$existing = $id === null ? null : $store->findById($id);
		if ($id !== null && $existing === null && !array_any(array_keys($this->defaults->all()), static fn(string $builtIn): bool => md5($builtIn) === $id)) {
			throw new InvalidField('tunable', 'The tunable you are editing no longer exists. Refresh the list.');
		}
		$clash = $store->find($tunable->name);
		if ($clash !== null && $clash->id() !== $existing?->id()) {
			throw new InvalidField('tunable', 'A custom tunable with this name already exists.');
		}
		$this->guardKernel($tunable, $acknowledged);
		$store->put($tunable, $existing?->name);
		return ['revision' => $store->revision(), 'id' => $tunable->id()];
	}

	/** @return array{revision:string} */
	public function remove(DOMDocument $doc, string $revision, string $id): array {
		$store = new TunableStore($doc);
		if (!hash_equals($store->revision(), $revision)) {
			throw new DomainException('The tunables changed. Refresh before saving.');
		}
		$existing = $store->findById($id);
		if ($existing === null) {
			throw new InvalidField('id', 'Only a saved custom tunable can be deleted.');
		}
		$store->remove($existing->name);
		return ['revision' => $store->revision()];
	}

	/**
	 * Apply every effective tunable now and verify each by reading it back.
	 * @return array{applied:int,unchanged:int,skipped:int,failures:list<array{name:string,message:string}>,revision:string}
	 */
	public function apply(DOMDocument $doc, string $revision): array {
		$store = new TunableStore($doc);
		if (!hash_equals($store->revision(), $revision)) {
			throw new DomainException('The tunables changed. Refresh before applying.');
		}
		$this->guard->enable();
		return $this->run(new TunableCatalog($this->defaults, $store));
	}

	/**
	 * Boot: the defaults, then the custom values, unless the guard or the rc switch says to skip them.
	 * @return array{applied:int,unchanged:int,skipped:int,failures:list<array{name:string,message:string}>,revision:string,customSkipped:?string}
	 */
	public function boot(DOMDocument $doc, bool $switchedOff): array {
		$catalog = new TunableCatalog($this->defaults, new TunableStore($doc));
		$reason = $switchedOff ? 'Custom tunables are switched off in rc.conf (freesense_sysctl_custom).' : $this->guard->skipReason();
		if ($reason !== null) {
			$outcomes = $this->applier->apply([], $catalog->effective()['optional']);
			return $this->summary($outcomes, $catalog->revision()) + ['customSkipped' => $reason];
		}
		$this->guard->begin();
		$result = $this->run($catalog);
		$this->guard->finish();
		return $result + ['customSkipped' => null];
	}

	/** @return array{applied:int,unchanged:int,skipped:int,failures:list<array{name:string,message:string}>,revision:string} */
	private function run(TunableCatalog $catalog): array {
		$effective = $catalog->effective();
		$outcomes = $this->applier->apply($effective['required'], $effective['optional']);
		$this->applied->record($catalog->revision(), $outcomes);
		return $this->summary($outcomes, $catalog->revision());
	}

	/** @param list<ApplyOutcome> $outcomes */
	private function summary(array $outcomes, string $revision): array {
		$count = static fn(string $status): int => count(array_filter($outcomes, static fn(ApplyOutcome $o): bool => $o->status === $status));
		return ['applied' => $count(ApplyOutcome::APPLIED), 'unchanged' => $count(ApplyOutcome::UNCHANGED), 'skipped' => $count(ApplyOutcome::SKIPPED),
			'failures' => array_values(array_map(static fn(ApplyOutcome $o): array => ['name' => $o->name, 'message' => $o->message],
				array_filter($outcomes, static fn(ApplyOutcome $o): bool => $o->failed()))), 'revision' => $revision];
	}

	private function guardKernel(Tunable $tunable, bool $acknowledged): void {
		$verdict = $this->safety->assess($tunable->name, $tunable->value);
		if ($verdict->level === Sensitivity::Refused) {
			throw new InvalidField('tunable', (string)$verdict->reason);
		}
		$state = $this->kernel->state($tunable->name->value);
		if ($state === null) {
			throw new InvalidField('tunable', 'The kernel settings cannot be checked right now, so nothing was saved.');
		}
		if ($state === OidState::Unknown) {
			throw new InvalidField('tunable', 'This kernel has no setting with this name.');
		}
		if ($state === OidState::ReadOnly) {
			throw new InvalidField('tunable', 'This setting cannot be changed while the system runs. Loader settings are on System > Advanced > Performance.');
		}
		if ($verdict->level === Sensitivity::NeedsAcknowledgement && !$acknowledged) {
			throw new InvalidField('acknowledge', (string)$verdict->reason . ' Confirm that you understand the risk.');
		}
	}
}
