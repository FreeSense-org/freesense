<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ApplyChanges;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Network\Interfaces\InterfaceAddresses;
use FreeSense\Network\Interfaces\InterfaceServices;
use FreeSense\Network\Wireless\WirelessService;
use FreeSense\Network\Routing\IpForwarding;
use FreeSense\Network\Routing\Ipv4Router;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Apply Changes of Firewall > Rules, NAT and Aliases and of the interface pages (1.2), each with the page's own grant.
 * `status` tells whether the saved configuration differs from the loaded policy; `apply` activates the checked candidate.
 * The interface form first puts the saved addresses of the WAN and optional interfaces into effect; a changed LAN address
 * waits for a reboot, so the browser session that applies it is not cut off.
 */
enum ApplyChangesForm: string implements SystemCommand {
	case Rules = 'applyFirewallRules';
	case Nat = 'applyNat';
	case Aliases = 'applyAliases';
	case Interfaces = 'applyInterfaces';

	public function path(): string {
		// Their own namespace: a page's saved-data paths stay free of the pending-state checks.
		return '/api/v1/apply/' . match ($this) {
			self::Rules => 'firewall', self::Nat => 'nat', self::Aliases => 'aliases', self::Interfaces => 'interfaces',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::Rules => ApiPermission::EditRules, self::Nat => ApiPermission::EditNat, self::Aliases => ApiPermission::EditAliases,
			self::Interfaces => ApiPermission::EditWanSettings,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'action' => ['type' => 'enum', 'required' => true, 'choices' => ['status', 'apply'], 'label' => 'Action'],
			'sha' => ['type' => 'string', 'required' => false, 'maxBytes' => 64, 'label' => 'Reviewed policy'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$authorize($store->document());
		$changes = new ApplyChanges($store, PolicyActivation::forStore($store), afterApply: static function () use ($store): void {
			// As a filter reload in 1.2: forwarding runs on the new generation when there is a WAN to route to.
			$switch = new IpForwarding();
			if (!$switch->enabled() && DefaultPolicy::hasWan($store->document())) {
				(new Ipv4Router(PolicyActivation::forStore($store), $switch))->start();
			}
		});
		try {
			if (($values['action'] ?? '') === 'status') {
				return $changes->status();
			}
			$notes = [];
			if ($this === self::Interfaces) {
				// A wireless network that changed goes on its radio before the address goes on the interface.
				if (PHP_OS === 'FreeBSD') {
					$wireless = (new WirelessService())->apply($store->document());
					$notes = [...$wireless['notes'], ...array_values($wireless['failed'])];
				}
				$notes = [...$notes, ...(new InterfaceAddresses())->reconfigure($store->document())];
			}
			$status = $changes->status();
			$sha = $values['sha'] ?? '';
			if ($this !== self::Interfaces && ($sha === '' || $sha !== $status['sha'])) {
				throw new DomainException('The configuration changed. Review the changes again.');
			}
			if ($status['sha'] === null) {
				throw new DomainException($status['error'] ?? 'The saved configuration does not compile.');
			}
			$result = $changes->apply($status['sha'], Closure::fromCallable($authorize));
			// The DHCP server and the resolver follow the interfaces, after the policy that lets their clients in.
			if ($this === self::Interfaces && PHP_OS === 'FreeBSD') {
				$notes = [...$notes, ...(new InterfaceServices())->apply()];
			}
			return $notes === [] ? $result : ['message' => $result['message'] . ' ' . implode(' ', $notes)] + $result;
		} catch (DomainException | InvalidArgumentException $error) {
			throw new FormError(409, 'apply_refused', $error->getMessage());
		} catch (FormError $error) {
			throw $error;
		} catch (RuntimeException | Throwable $error) {
			throw new FormError(503, 'apply_failed', 'The changes could not be applied; the previous rules stay active. ' . $error->getMessage());
		}
	}
}
