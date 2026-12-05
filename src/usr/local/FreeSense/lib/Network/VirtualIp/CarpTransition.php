<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Ppp\PppLink;
use FreeSense\Notifications\Severity;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * What the pinned rc.carpmaster and rc.carpbackup did for one CARP address that changed state, beyond the services every
 * transition restarts (freesense-vip): the PPP links that use the virtual IP as their port start on MASTER and stop on BACKUP,
 * and the administrator is told. The captive portal keeps no session peer, so it has nothing to pull here. Runs from devd
 * without the configuration lock; each step reports and the others still run.
 */
final readonly class CarpTransition {
	/**
	 * @param Closure(Severity,string,string):void $notify raises the notice (subject, body)
	 * @param ?Closure(DOMDocument,string,bool):string $ppp starts (true) or stops one interface's link, for tests
	 */
	public function __construct(private ConfigurationStore $store, private Closure $notify, private ?Closure $ppp = null) {}

	/** @return list<string> the actions taken, for the log */
	public function handle(int $vhid, string $device, string $state): array {
		if (!in_array($state, ['MASTER', 'BACKUP'], true)) {
			return [];
		}
		$actions = [];
		try {
			$found = $this->store->withLockedDocument(function (DOMDocument $doc) use ($vhid, $device, $state, &$actions): ?array {
				$vip = self::find($doc, $vhid, $device);
				if ($vip === null) {
					return null;
				}
				foreach (PppLink::rolesOnCarp($doc, $device, $vhid) as $role) {
					try {
						$actions[] = $this->ppp !== null ? ($this->ppp)($doc, $role, $state === 'MASTER') : $this->link($doc, $role, $state === 'MASTER');
					} catch (RuntimeException | InvalidArgumentException $error) {
						$actions[] = "$role: " . $error->getMessage();
					}
				}
				return $vip;
			});
		} catch (Throwable) {
			$found = null;
			$actions[] = 'The configuration could not be read.';
		}
		if ($found !== null) {
			$text = sprintf('HA cluster member "%s@%s" (%s) has resumed CARP state "%s".', $vhid, $device, $found['address'], $state);
			($this->notify)($state === 'MASTER' ? Severity::Warning : Severity::Info, 'CARP state of VHID ' . $vhid . ' on ' . $device . ' is ' . $state, $text);
			$actions[] = 'notice';
		}
		return $actions;
	}

	/** @return array{address:string,role:string}|null the configured CARP address of this VHID on the device */
	private static function find(DOMDocument $doc, int $vhid, string $device): ?array {
		foreach (VirtualIps::entries($doc) as $vip) {
			if ($vip['mode'] !== 'carp' || (int)$vip['vhid'] !== $vhid) {
				continue;
			}
			try {
				if (InterfaceBinding::forRole($doc, $vip['role'])->device === $device) {
					return ['address' => $vip['address'], 'role' => $vip['role']];
				}
			} catch (InvalidArgumentException) {
				continue;
			}
		}
		return null;
	}

	private function link(DOMDocument $doc, string $role, bool $master): string {
		$link = new PppLink();
		if ($master) {
			return $link->configure($doc, $role);
		}
		$link->stop($role);
		return "Stopped the PPP link of $role: its CARP virtual IP is BACKUP.";
	}
}
