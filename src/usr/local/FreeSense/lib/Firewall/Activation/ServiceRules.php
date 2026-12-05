<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use DOMDocument;
use FreeSense\Firewall\Automatic\CaptivePortalPolicy;
use FreeSense\Firewall\Automatic\IpsecPolicy;
use FreeSense\Firewall\Automatic\OpenVpnPolicy;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Firewall\Automatic\ServicePermits;

/**
 * The automatic rules a service owns inside the firewall policy. Saving or applying that service replaces exactly these
 * parts of the confirmed compiler input; rules, NAT, aliases and every other service stay as confirmed, so a draft the
 * operator has not applied is never loaded. Pure: it only builds the next candidate.
 */
final readonly class ServiceRules {
	public const string UPNP = 'upnp';
	public const string IGMP = 'igmp';
	/** IPsec permits, enc0 pass and NAT, plus the VPN networks that policy routing leaves out. */
	public const string IPSEC = 'ipsec';
	public const string PORTAL = 'captive_portal';
	/** The blocks and transparent redirects Optional Packages declare (PackageHook), as the operator enabled them. */
	public const string PACKAGE_HOOK = 'package_hook';
	/** The compiler inputs these parts live in. */
	private const array INPUTS = ['services', 'ipsec', 'openvpn', 'captive_portal', 'package_hook'];

	/** The confirmed candidate with the saved rules of the named services; the same object when they are already in it. */
	public static function saved(DOMDocument $doc, SavedCandidate $confirmed, string ...$parts): SavedCandidate {
		$input = $confirmed->input();
		$next = [];
		if (array_intersect($parts, [self::UPNP, self::IGMP]) !== []) {
			$saved = ServicePermits::fromDocument($doc)?->input ?? [];
			$services = $input['services'] ?? [];
			foreach ([self::UPNP, self::IGMP] as $part) {
				if (!in_array($part, $parts, true)) continue;
				unset($services[$part]);
				if (isset($saved[$part])) $services[$part] = $saved[$part];
			}
			// The compiler's order, whichever part changed last.
			$ordered = array_replace(array_intersect_key([self::UPNP => null, self::IGMP => null], $services), $services);
			$next['services'] = $ordered === [] ? null : $ordered;
		}
		if (in_array(self::IPSEC, $parts, true)) {
			$next['ipsec'] = IpsecPolicy::fromDocument($doc)?->input;
			$openvpn = $input['openvpn'] ?? [];
			$negate = OpenVpnPolicy::fromDocument($doc)?->input['negate'] ?? null;
			unset($openvpn['negate']);
			if ($negate !== null) $openvpn['negate'] = $negate;
			$next['openvpn'] = $openvpn === [] ? null : $openvpn;
		}
		if (in_array(self::PORTAL, $parts, true)) {
			$next['captive_portal'] = CaptivePortalPolicy::fromDocument($doc)?->input;
		}
		if (in_array(self::PACKAGE_HOOK, $parts, true)) {
			$next['package_hook'] = PackageHook::fromDocument($doc)?->input;
		}
		return $confirmed->withServiceInput($next);
	}

	/** The confirmed candidate with this zone closed (CaptivePortalPolicy); the same object when it has no device to block. */
	public static function closedZone(DOMDocument $doc, SavedCandidate $confirmed, string $zone): SavedCandidate {
		$portal = CaptivePortalPolicy::withClosedZone($doc, $zone, $confirmed->portal);
		return $portal === null ? $confirmed : $confirmed->withServiceInput(['captive_portal' => $portal->input]);
	}

	/** Whether two candidates differ in nothing but the rules services own (and the live gateway selection). */
	public static function retainsApproval(SavedCandidate $before, SavedCandidate $after): bool {
		if ($before->ruleRevision !== $after->ruleRevision || $before->natRevision !== $after->natRevision) return false;
		$strip = static function (SavedCandidate $candidate): array {
			$input = $candidate->input();
			$openvpn = $input['openvpn'] ?? [];
			unset($openvpn['negate']);
			foreach (self::INPUTS as $name) unset($input[$name]);
			unset($input['gateway_routes']);
			return [$input, $openvpn];
		};
		return $strip($before) === $strip($after)
			&& $before->gatewayRoutes?->authorityDigest() === $after->gatewayRoutes?->authorityDigest();
	}
}
