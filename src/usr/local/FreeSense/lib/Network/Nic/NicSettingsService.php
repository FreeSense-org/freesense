<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Interfaces > NIC Settings: listing, details, per-adapter settings and the profile (see CONTRACT.md).
 *
 * A write holds the configuration lock for the whole change. It edits the configuration document, applies the
 * result to the adapters and the boot drop-in, and only then lets the store commit. A failed apply therefore
 * leaves the committed configuration untouched and puts the adapters and the drop-in back; a failed commit
 * puts the adapters and the drop-in back as well.
 */
final readonly class NicSettingsService implements NicSettingsOperations {
	public const string STALE = 'NIC settings changed. Reload before saving.';
	private const string REBOOT_NOTE = ' Queue and descriptor changes take effect after a reboot.';

	public function __construct(
		private ConfigurationStore $store,
		private NicInventory $inventory,
		private NicApplier $applier,
		private EffectiveSettingsResolver $resolver = new EffectiveSettingsResolver(),
		private TuningRecommender $recommender = new TuningRecommender(),
	) {}

	public static function standard(ConfigurationStore $store): self {
		$inventory = new NicInventory();
		return new self($store, $inventory, new NicApplier($inventory));
	}

	/** Reapply the committed policy on boot, configuration replacement or physical device arrival. */
	public function applySaved(?string $device = null): bool {
		return $this->store->withLockedDocument(function (DOMDocument $doc) use ($device): bool {
			$cfg = new NicSettingsDocument($doc);
			if ($device !== null) {
				$adapter = NicInventory::physical($device) ? $this->inventory->adapter($device) : null;
				if ($adapter !== null) {
					$this->applier->apply($adapter, $this->effective($adapter, $cfg), $cfg->saved($adapter->id()));
				}
				return false;
			}
			// A driver refusing its settings must not prevent the remaining adapters from receiving theirs.
			$errors = [];
			foreach ($this->inventory->adapters() as $adapter) {
				try {
					$this->applier->apply($adapter, $this->effective($adapter, $cfg), $cfg->saved($adapter->id()));
				} catch (RuntimeException $error) {
					$errors[] = $adapter->device() . ': ' . $error->getMessage();
				}
			}
			$lines = NicBootFile::lines($cfg->bootTuning(), $cfg->hnAltq());
			$previous = $this->applier->writeBoot($lines);
			if ($errors !== []) {
				throw new RuntimeException(implode(' ', $errors));
			}
			return ($previous ?? '') !== NicBootFile::render($lines);
		});
	}

	public function inventory(): array {
		$cfg = new NicSettingsDocument($this->store->document());
		$assignments = $cfg->assignments();
		$rows = [];
		foreach ($this->inventory->adapters() as $adapter) {
			$rows[] = $this->row($adapter, $cfg, $assignments);
		}
		return ['revision' => $cfg->revision(), 'profile' => $cfg->profile()->value, 'adapters' => $rows];
	}

	public function adapter(string $id): array {
		$cfg = new NicSettingsDocument($this->store->document());
		$adapter = $this->find($id);
		$saved = $cfg->saved($adapter->id());
		$profile = $cfg->profile();
		$detected = $adapter->tuning();
		$caps = $adapter->capabilities();
		$defaults = $this->resolver->resolve($adapter->device(), $profile, $cfg->checksumDefaultOff(), AdapterSettings::defaults());
		$controls = [];
		foreach (TuningControl::cases() as $control) {
			if (!$detected->has($control)) {
				continue;
			}
			$entry = [
				'label' => $control->label(),
				'type' => match ($control->kind()) { 'choice' => 'choice', 'count' => 'count', default => 'size' },
				'apply' => $control->apply(),
				'current' => $detected->controls[$control->value],
				'saved' => $saved->tuning[$control->value] ?? '',
				'help' => self::tuningHelp($control),
			];
			if ($control->kind() === 'choice') {
				$entry['choices'] = array_map('strval', $control->choices($detected->driver));
			} elseif ($control->kind() === 'count') {
				$entry += ['min' => 1, 'max' => max(1, $this->inventory->cpuCount())];
			} else {
				$entry += ['min' => 64, 'max' => 16384];
			}
			$controls[$control->value] = $entry;
		}
		$recommended = $this->recommender->recommend($detected, $profile);
		$differences = [];
		foreach ($this->recommender->differences($detected, $recommended) as $setting => $values) {
			$differences[] = ['setting' => $setting] + $values;
		}
		$capabilities = [];
		foreach ($adapter->link->capabilities as $name) {
			$capabilities[] = ['name' => $name, 'enabled' => in_array($name, $adapter->link->enabled, true)];
		}
		$pci = $detected->pci;
		return $this->row($adapter, $cfg, $cfg->assignments()) + [
			'revision' => $cfg->revision(self::identity($adapter)),
			'settings' => $this->shownSettings($saved, $caps),
			'profileDefaults' => $defaults->offloads,
			'supportedSettings' => array_values(array_map(
				static fn(OffloadSetting $s): string => $s->value,
				array_filter(OffloadSetting::cases(), static fn(OffloadSetting $s): bool => $caps->supports($s)),
			)),
			'checksumGuarded' => $this->resolver->checksumGuarded($adapter->device()),
			'mtuSaved' => $saved->mtu,
			'jumbo' => $caps->jumbo(),
			'capabilities' => $capabilities,
			'tuning' => [
				'controls' => $controls,
				'rxqs' => $detected->rxqs,
				'txqs' => $detected->txqs,
				'queueCpus' => array_values($detected->queueCpus),
				'cpuCount' => $this->inventory->cpuCount(),
				'pci' => isset($pci['vendor'], $pci['device']) ? $pci['vendor'] . ':' . $pci['device'] : null,
				'description' => $adapter->driver->description,
			],
			'counters' => $detected->counters,
			'differences' => $differences,
			'hints' => $adapter->hints(),
		];
	}

	public function profile(): array {
		$cfg = new NicSettingsDocument($this->store->document());
		$profiles = [];
		foreach (NicProfile::cases() as $profile) {
			$profiles[] = [
				'id' => $profile->value, 'label' => $profile->label(), 'help' => self::profileHelp($profile),
				'offloads' => array_intersect_key($profile->offloads(), array_flip(['checksum', 'tso', 'lro', 'vlan'])),
			];
		}
		return [
			'revision' => $cfg->revision(), 'profile' => $cfg->profile()->value, 'profiles' => $profiles,
			'checksumDefaultOff' => $cfg->checksumDefaultOff(), 'checksumDefaultImported' => $cfg->checksumDefaultOff(),
			'hnAltq' => $cfg->hnAltq(),
		];
	}

	public function saveAdapter(string $id, array $input, ?callable $authorize = null): array {
		$revision = self::revision($input);
		$adapter = $this->find($id);
		$result = (new AdapterSettingsValidator(new TuningValidator($this->inventory->cpuCount())))
			->validate(array_diff_key($input, ['revision' => true]), $adapter->capabilities(), $adapter->tuning());
		if (!$result->valid()) {
			throw self::invalid($result->errors);
		}
		$settings = $result->settings;
		return $this->transact(function (DOMDocument $doc, ?Closure &$undo) use ($adapter, $settings, $revision, $authorize): array {
			if ($authorize !== null) {
				$authorize($doc);
			}
			$cfg = new NicSettingsDocument($doc);
			self::requireRevision($cfg, $adapter, $revision);
			$old = $cfg->saved($adapter->id());
			$cfg->saveAdapter($adapter, $settings);
			return $this->finish($cfg, [$adapter], $undo, $settings->rebootNeededFrom($old),
				"Settings for {$adapter->device()} were saved and applied.", $adapter);
		});
	}

	public function applyRecommended(string $id, string $revision, ?callable $authorize = null): array {
		$adapter = $this->find($id);
		return $this->transact(function (DOMDocument $doc, ?Closure &$undo) use ($adapter, $revision, $authorize): array {
			if ($authorize !== null) {
				$authorize($doc);
			}
			$cfg = new NicSettingsDocument($doc);
			self::requireRevision($cfg, $adapter, $revision);
			$recommended = $this->recommender->recommend($adapter->tuning(), $cfg->profile());
			if ($recommended === []) {
				throw new InvalidArgumentException("There is nothing to recommend for {$adapter->device()} under this profile.");
			}
			$old = $cfg->saved($adapter->id());
			$new = new AdapterSettings($old->offloads, $old->mtu, array_merge($old->tuning, $recommended));
			$cfg->saveAdapter($adapter, $new);
			return $this->finish($cfg, [$adapter], $undo, $new->rebootNeededFrom($old),
				"The recommended tuning was applied to {$adapter->device()}.", $adapter);
		});
	}

	public function saveProfile(array $input, ?callable $authorize = null): array {
		$revision = self::revision($input);
		$errors = array_map(
			static fn(string $field): NicFieldError => new NicFieldError($field, 'unknown_field', 'This field is not recognised.'),
			array_values(array_diff(array_keys($input), ['revision', 'profile', 'checksumDefaultOff', 'hnAltq'])),
		);
		$profile = is_string($input['profile'] ?? null) ? NicProfile::tryFrom($input['profile']) : null;
		if ($profile === null) {
			$errors[] = new NicFieldError('profile', 'profile', 'Invalid NIC profile.');
		}
		foreach (['checksumDefaultOff', 'hnAltq'] as $field) {
			if (!is_bool($input[$field] ?? null)) {
				$errors[] = new NicFieldError($field, 'type', 'This setting must be on or off.');
			}
		}
		if ($errors !== []) {
			throw self::invalid($errors);
		}
		return $this->transact(function (DOMDocument $doc, ?Closure &$undo) use ($input, $profile, $revision, $authorize): array {
			if ($authorize !== null) {
				$authorize($doc);
			}
			$cfg = new NicSettingsDocument($doc);
			if (!hash_equals($cfg->revision(), $revision)) {
				throw new DomainException(self::STALE);
			}
			if ($input['checksumDefaultOff'] && !$cfg->checksumDefaultOff()) {
				throw self::invalid([new NicFieldError('checksumDefaultOff', 'checksum_default',
					'The imported checksum setting can only be cleared; turn checksum offload off for an adapter instead.')]);
			}
			$altq = $cfg->hnAltq();
			$cfg->saveProfile($profile, $input['checksumDefaultOff'], $input['hnAltq']);
			return $this->finish($cfg, array_values($this->inventory->adapters()), $undo, $altq !== $input['hnAltq'],
				'The profile was saved and applied to every adapter that inherits it.', null,
				' The ALTQ change takes effect after a reboot.');
		});
	}

	/** Applies the edited document to the adapters and the boot drop-in; arranges the undo for a failed commit. */
	private function finish(NicSettingsDocument $cfg, array $targets, ?Closure &$undo, bool $reboot, string $message, ?NicAdapter $identity,
		string $rebootNote = self::REBOOT_NOTE): array {
		$previousBoot = $this->applier->writeBoot(NicBootFile::lines($cfg->bootTuning(), $cfg->hnAltq()));
		$restored = [];
		$rollback = function () use (&$restored, $previousBoot): void {
			foreach (array_reverse($restored) as $state) {
				try {
					$this->applier->restore($state);
				} catch (Throwable) {
					/* keep restoring the others */
				}
			}
			$this->applier->restoreBoot($previousBoot);
		};
		try {
			foreach ($targets as $adapter) {
				$state = $this->applier->snapshot($adapter);
				$this->applier->apply($adapter, $this->effective($adapter, $cfg), $cfg->saved($adapter->id()));
				$restored[] = $state;
			}
		} catch (Throwable $error) {
			$rollback();
			throw new RuntimeException('The NIC settings could not be applied; the previous settings were restored. ' . $error->getMessage(), 0, $error);
		}
		$undo = $rollback;
		return ['message' => $message . ($reboot ? $rebootNote : ''), 'reboot' => $reboot,
			'revision' => $cfg->revision($identity === null ? '' : self::identity($identity))];
	}

	/** @param callable(DOMDocument, ?Closure &): array $work */
	private function transact(callable $work): array {
		$undo = null;
		try {
			return $this->store->editDocument(static function (DOMDocument $doc) use ($work, &$undo): array {
				return $work($doc, $undo);
			});
		} catch (Throwable $error) {
			if ($undo !== null) {
				$undo();
			}
			throw $error;
		}
	}

	private function effective(NicAdapter $adapter, NicSettingsDocument $cfg): EffectiveSettings {
		return $this->resolver->resolve($adapter->device(), $cfg->profile(), $cfg->checksumDefaultOff(), $cfg->saved($adapter->id()));
	}

	private function find(string $id): NicAdapter {
		foreach ($this->inventory->adapters() as $adapter) {
			if ($adapter->id() === $id || $adapter->device() === $id) {
				return $adapter;
			}
		}
		throw new \OutOfBoundsException('Unknown network adapter.');
	}

	private static function identity(NicAdapter $adapter): string {
		return $adapter->id() . '|' . $adapter->device() . '|' . $adapter->link->mac;
	}

	private static function revision(array $input): string {
		if (!is_string($input['revision'] ?? null) || !preg_match('/^[0-9a-f]{64}$/D', $input['revision'])) {
			throw new InvalidField('revision', 'The revision is missing or invalid. Reload before saving.');
		}
		return $input['revision'];
	}

	private static function requireRevision(NicSettingsDocument $cfg, NicAdapter $adapter, string $revision): void {
		if (!hash_equals($cfg->revision(self::identity($adapter)), $revision)) {
			throw new DomainException(self::STALE);
		}
	}

	/** @param list<NicFieldError> $errors */
	private static function invalid(array $errors): InvalidField {
		$first = array_shift($errors);
		$more = array_map(static fn(NicFieldError $e): string => $e->field . ': ' . $e->message, $errors);
		return new InvalidField($first->field, $first->message . ($more === [] ? '' : ' Also: ' . implode(' ', $more)));
	}

	/** @param array<string,string> $assignments */
	private function row(NicAdapter $adapter, NicSettingsDocument $cfg, array $assignments): array {
		$saved = $cfg->saved($adapter->id());
		$caps = $adapter->capabilities();
		$offloads = [];
		foreach ([OffloadSetting::Checksum, OffloadSetting::Tso, OffloadSetting::Lro, OffloadSetting::Vlan, OffloadSetting::Ipsec] as $setting) {
			if ($setting === OffloadSetting::Ipsec && !$caps->supports($setting)) {
				continue;
			}
			$offloads[$setting->value] = ['supported' => $caps->supports($setting), 'on' => $adapter->offloadOn($setting),
				'custom' => ($saved->offloads[$setting->value] ?? 'inherit') !== 'inherit'];
		}
		return [
			'id' => $adapter->id(), 'device' => $adapter->device(), 'driver' => $adapter->driverName(),
			'assignment' => $assignments[$adapter->device()] ?? 'Unassigned', 'assigned' => isset($assignments[$adapter->device()]),
			'hardware' => $adapter->driver->description !== '' ? $adapter->driver->description : $adapter->driverName(),
			'mac' => $adapter->link->mac,
			'link' => ['state' => $adapter->link->up ? 'up' : 'down', 'media' => $adapter->link->media],
			'mtu' => $adapter->link->mtu, 'mtuCustom' => $saved->mtu !== null,
			'offloads' => $offloads, 'tuned' => $saved->tuning !== [],
		];
	}

	/** A saved value for a setting the adapter no longer supports is shown as the profile default, so a resubmit stays valid. */
	private function shownSettings(AdapterSettings $saved, AdapterCapabilities $caps): array {
		$result = [];
		foreach (OffloadSetting::cases() as $setting) {
			$result[$setting->value] = $caps->supports($setting) ? ($saved->offloads[$setting->value] ?? 'inherit') : 'inherit';
		}
		return $result;
	}

	private static function profileHelp(NicProfile $profile): string {
		return match ($profile) {
			NicProfile::Firewall => 'Checksum and VLAN offload on; TSO and LRO off, because they merge packets that a router must forward unchanged.',
			NicProfile::Throughput => 'Also turns TSO and LRO on. Use it for a host that terminates traffic, not for a forwarding firewall.',
			NicProfile::Latency => 'Like Firewall Balanced, with the lowest interrupt moderation delay the driver offers.',
			NicProfile::Capture => 'Turns every offload off so captured packets match what is on the wire.',
		};
	}

	private static function tuningHelp(TuningControl $control): string {
		return match ($control) {
			TuningControl::FlowControl => 'Pause frames. A router should not stall every flow behind one slow link, so Off is recommended.',
			TuningControl::InterruptModeration => 'Adaptive interrupt moderation trades latency for CPU use.',
			TuningControl::TxAbdicate => 'Lets the transmit path hand packets to the driver thread. Recommended on for forwarding.',
			TuningControl::Queues => 'Receive and transmit queues. Empty keeps the driver default. Takes effect after a reboot.',
			TuningControl::ReceiveDescriptors => 'Receive ring size, a power of two. Empty keeps the driver default. Takes effect after a reboot.',
			TuningControl::TransmitDescriptors => 'Transmit ring size, a power of two. Empty keeps the driver default. Takes effect after a reboot.',
		};
	}
}
