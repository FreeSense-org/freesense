<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\Activation\PolicyActivation;

/** The effective IPv4 WAN return path is independent of unsaved and unapproved rule edits. */
final class DhcpReturnView {
	private static function eligible(DOMDocument $doc, ApiIdentity $user): bool {
		$roles = $user->ruleRoles(false);
		return ($roles === null || in_array('wan', $roles, true))
			&& IngressLinks::managedDhcpWan($doc) !== null;
	}

	/** Query the activation owner only for an authorized DHCP WAN, even if the operator removed all WAN draft rows. */
	public static function read(ConfigurationStore $store, DOMDocument $doc, ApiIdentity $user, array $rules, ?Closure $reader): array {
		if (!self::eligible($doc, $user)) {
			return [];
		}
		$authorize = static function (DOMDocument $locked) use ($user): void {
			$current = ApiIdentity::resume($locked, $user->credentialBinding(), time());
			if (!(new DOMXPath($locked))->evaluate('boolean(/freesense/restapi/enable)') || $current === null
				|| $current->ruleRoles(false) !== $user->ruleRoles(false) || $current->ruleRoles(true) !== $user->ruleRoles(true)
				|| !self::eligible($locked, $current)) {
				throw new FormError(403, 'forbidden', 'Access or the WAN assignment changed. Refresh before continuing.');
			}
		};
		try {
			$status = $reader === null ? PolicyActivation::forStore($store)->dhcpReturnStatus($authorize) : $reader($store, $authorize);
		} catch (FormError $error) {
			throw $error;
		} catch (\RuntimeException | \DomainException | \InvalidArgumentException | \JsonException) {
			// Keep the saved rule editor available when native verification is unavailable.
			$status = ['phase'=>'unavailable'];
		}
		if ($status === null) {
			foreach ($rules as $row) {
				if ($row['enabled'] && $row['action'] === 'pass' && ($row['traffic'] ?? 'transit') === 'transit'
					&& ($row['family'] ?? 'inet') === 'inet' && ($row['interface'] ?? 'lan') === 'wan') {
					return ['dhcp_return'=>['source'=>'dhcp','phase'=>'unapproved','gateway'=>null,'expires'=>null,'reason'=>'approval_required']];
				}
			}
			return [];
		}
		$phase = $status['phase'] ?? null;
		$gateway = $status['gateway'] ?? null;
		$expires = $status['expires'] ?? null;
		$reason = $status['reason'] ?? null;
		if (!in_array($phase, ['open','withdrawn','pending'], true)
			|| ($gateway !== null && (!is_string($gateway) || filter_var($gateway, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false))
			|| ($expires !== null && (!is_int($expires) || $expires < 1 || $expires > 253402300799))
			|| (($gateway === null) !== ($expires === null))
			|| ($phase === 'open' && $gateway === null && $reason !== 'lease_unavailable')) {
			$phase = 'unavailable';
			$gateway = $expires = $reason = null;
		}
		$reasons = ['verified','lease_unavailable','tuple_changed','approval_required','native_mismatch','transition_pending'];
		return ['dhcp_return'=>['source'=>'dhcp','phase'=>$phase,'gateway'=>$gateway,'expires'=>$expires,
			'reason'=>in_array($reason, $reasons, true) ? $reason : null]];
	}
}
