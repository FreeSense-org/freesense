<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthCache;
use FreeSense\Auth\Servers\ShellAuthPlan;
use FreeSense\Auth\Servers\ShellAuthService;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Voucher\VoucherLedger;
use FreeSense\CaptivePortal\VoucherSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ServiceActivation;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Network\Gateways\DefaultGatewayRoute;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisementOptions;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\System\CommandOutput;
use FreeSense\Vpn\Ipsec\IpsecApply;
use RuntimeException;
use Throwable;

/**
 * How each received section takes effect on this node, through the owner the pages use (1.2 restore_config_section
 * called the matching *_configure functions). Each returns its message; an exception is reported as a failed section.
 */
final class HaServiceOwners {
	/** @return array<string,Closure(ConfigurationStore,DOMDocument):string> */
	public static function standard(): array {
		return [
			'synchronizeauthservers' => static function (ConfigurationStore $store): string {
				(new ExternalAuthCache($store->directory))->clear();
				$document = $store->document();
				$settings = WebGuiAuthSettings::read($document);
				if ($settings->shellAuth) {
					$server = (new AuthServers(new ConfiguredCaRefids()))->find($document, $settings->authmode);
					if ($server !== null && !(new ShellAuthService())->tryApply(ShellAuthPlan::forDocument($document, true, $server))) {
						throw new RuntimeException('The shell login files could not be written.');
					}
				}
				return 'Used from the next sign-in.';
			},
			'synchronizevirtualip' => static function (ConfigurationStore $store): string {
				$store->withLockedDocument(static function (DOMDocument $doc) use ($store): void {
					(new VirtualIpService($store))->apply($doc, VirtualIps::draft($doc)['revision']);
				});
				return 'The virtual IP addresses are active.';
			},
			'synchronizestaticroutes' => static function (ConfigurationStore $store): string {
				$store->withLockedDocument(static function (DOMDocument $doc) use ($store): void {
					(new StaticRouteService($store))->apply($doc, StaticRouting::draft($doc)['revision'], 'all');
					// The confirmed gateways may change the path of the selected default gateway; its owner follows them.
					(new DefaultGatewayRoute($store))->reconcile($doc, time());
				});
				return 'The static routes and gateways are active.';
			},
			'synchronizednsforwarder' => self::commands('The DNS services run with the received settings.',
				['/usr/local/sbin/freesense-resolver', 'apply'], ['/usr/local/sbin/freesense-dns-forwarder', 'apply']),
			'synchronizedhcpd' => self::commands('The DHCP server runs with the received settings.', ['/usr/local/sbin/freesense-dhcp4', 'apply']),
			'synchronizekea6' => static function (ConfigurationStore $store, DOMDocument $before): string {
				$store->editDocument(static fn(DOMDocument $doc) => self::approveAdvertisements($doc));
				return self::commands('The DHCPv6 server and router advertisements run with the received settings.',
					['/usr/local/sbin/freesense-kea6', 'apply'], ['/usr/local/sbin/freesense-ra', 'start'])($store, $before);
			},
			'synchronizedhcrelay' => self::commands('The DHCP relay runs with the received settings.', ['/usr/local/sbin/freesense-dhcp-relay', 'apply', '4']),
			'synchronizedhcrelay6' => self::commands('The DHCPv6 relay runs with the received settings.', ['/usr/local/sbin/freesense-dhcp-relay', 'apply', '6']),
			'synchronizeipsec' => static function (ConfigurationStore $store): string {
				$report = IpsecApply::run($store, static function (): void {});
				if ($report['firewall'] !== 'applied') {
					throw new RuntimeException('The IPsec firewall rules were not loaded.');
				}
				return 'IPsec runs with the received settings.';
			},
			'synchronizeopenvpn' => self::commands('OpenVPN runs with the received settings.', ['/usr/local/sbin/freesense-openvpn', 'apply']),
			'synchronizecaptiveportal' => static function (ConfigurationStore $store, DOMDocument $before): string {
				$document = $store->document();
				self::forgetChangedRolls($before, $document, new VoucherLedger(PortalDatabase::standard()));
				$refused = ServiceActivation::apply($store, static function (): void {}, [ServiceRules::PORTAL]);
				$message = self::commands('The captive portal runs with the received zones. Connected users stay per firewall.',
					['/usr/local/sbin/freesense-portal', 'apply'])($store, $before);
				if ($refused !== null) {
					throw new RuntimeException('The captive portal firewall rules were not loaded.');
				}
				return $message;
			},
			'synchronizewol' => static fn(): string => 'Saved. The devices are used when they are woken.',
		];
	}

	/**
	 * The router advertisement settings arrive in dhcpdv6; what radvd serves is bound to this node's own link-local source,
	 * so each interface that has a received mode is approved again here.
	 */
	public static function approveAdvertisements(DOMDocument $document, ?callable $observe = null): void {
		foreach (RouterAdvertisement::offeredRoles($document) as $role) {
			$stored = RouterAdvertisementOptions::read($document, $role);
			if ($stored['mode'] === null || !in_array($stored['mode'], RouterAdvertisement::MODES, true)) {
				continue;
			}
			try {
				$snapshot = RouterAdvertisement::snapshot($document, $role);
				RouterAdvertisement::edit($document, $snapshot['revision'], $stored['mode'], $stored['priority'] ?? 'normal', $stored['dns'], $observe,
					null, $role);
			} catch (Throwable $error) {
				if ($stored['mode'] !== 'disabled') {
					throw new RuntimeException('Router advertisements could not be set up on ' . $role . '.', previous: $error);
				}
			}
		}
	}

	/** A roll the sender changed or removed starts again from the received state; an unchanged roll keeps this node's usage. */
	public static function forgetChangedRolls(DOMDocument $before, DOMDocument $after, VoucherLedger $ledger): void {
		foreach (array_keys(PortalConfig::zones($before, 'voucher')) as $zone) {
			$received = [];
			foreach (VoucherSettings::rolls($after, (string)$zone) as $roll) {
				$received[$roll['number']] = $roll;
			}
			foreach (VoucherSettings::rolls($before, (string)$zone) as $roll) {
				if (($received[$roll['number']] ?? null) !== $roll) {
					$ledger->forget((string)$zone, $roll['number']);
				}
			}
		}
	}

	/** @param list<string> ...$commands fixed programs with their arguments @return Closure(ConfigurationStore,DOMDocument):string */
	private static function commands(string $message, array ...$commands): Closure {
		return static function () use ($message, $commands): string {
			$failed = false;
			foreach ($commands as $argv) {
				// -f: without it FreeBSD's timeout also waits for, and then kills, the daemon the command started.
				$failed = CommandOutput::read(['/usr/bin/timeout', '-f', '-k', '5', '120', ...$argv], 65536)->exitCode !== 0 || $failed;
			}
			if ($failed) {
				throw new RuntimeException('The service command failed.');
			}
			return $message;
		};
	}
}
