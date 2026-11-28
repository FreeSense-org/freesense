<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthCache;
use FreeSense\Auth\Servers\ShellAuthPlan;
use FreeSense\Auth\Servers\ShellAuthService;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\DefaultGatewayRoute;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * The receiving node of the configuration sync puts the received sections into effect, as the pinned XMLRPC restore did after it
 * wrote them, through each section's own owner: users and groups go through the account transaction (the FreeBSD accounts change
 * with the saved document, or nothing is saved); after the commit, authentication servers drop their cached answers and rewrite
 * the shell login files, the DHCP server and the DNS resolver are applied by their service commands, and static routes, gateways
 * and virtual IPs are activated by their services. The firewall sections (rules, aliases, NAT) and certificates are saved only:
 * a received firewall policy is never activated without the confirmation the firewall owner requires, and certificates have no
 * service of their own. Each section reports applied, saved or failed with a fixed message; native diagnostics stay out of it.
 */
final readonly class HaSyncApplier {
	public const string APPLIED = 'applied';
	public const string SAVED = 'saved';
	public const string FAILED = 'failed';
	public const string USERS = 'synchronizeusers';
	/** Sections that are saved without a native apply here, and why. */
	public const array SAVED_ONLY = [
		'synchronizerules' => 'Saved. Review and apply the firewall policy on this firewall; a received policy is not activated without that confirmation.',
		'synchronizealiases' => 'Saved. Review and apply the firewall policy on this firewall; a received policy is not activated without that confirmation.',
		'synchronizenat' => 'Saved. Review and apply the firewall policy on this firewall; a received policy is not activated without that confirmation.',
		'synchronizecerts' => 'Saved. A service that uses a certificate reads it when it is applied or restarted.',
	];
	public const string FAILURE = 'Saved, but applying it failed on this firewall. Apply it there.';

	/**
	 * @param ?Closure(callable(DOMDocument):list<string>):list<string> $accounts runs the receive inside the account transaction
	 * @param array<string,Closure(ConfigurationStore):string> $owners the native apply of a section after the commit; returns the message
	 */
	public function __construct(private ?Closure $accounts, private array $owners) {}

	public static function standard(ConfigurationStore $store): self {
		$command = static function (string $program, string $message): Closure {
			return static function () use ($program, $message): string {
				$result = CommandOutput::read(['/usr/bin/timeout', '-k', '5', '120', $program, 'apply'], 65536);
				if ($result->exitCode !== 0) {
					throw new RuntimeException('The service command failed.');
				}
				return $message;
			};
		};
		return new self(
			static fn(callable $receive): array => (new AccountService($store, new AccountOs()))->applyDocumentChange($receive),
			[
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
				'synchronizedhcpd' => $command('/usr/local/sbin/freesense-dhcp4', 'The DHCP server runs with the received settings.'),
				'synchronizednsforwarder' => $command('/usr/local/sbin/freesense-resolver', 'The DNS resolver runs with the received settings.'),
				'synchronizestaticroutes' => static function (ConfigurationStore $store): string {
					$store->withLockedDocument(static function (DOMDocument $doc) use ($store): void {
						(new StaticRouteService($store))->apply($doc, StaticRouting::draft($doc)['revision'], 'all');
						// The confirmed gateways may change the path of the selected default gateway; its owner follows them.
						(new DefaultGatewayRoute($store))->reconcile($doc, time());
					});
					return 'The static routes and gateways are active.';
				},
				'synchronizevirtualip' => static function (ConfigurationStore $store): string {
					$store->withLockedDocument(static function (DOMDocument $doc) use ($store): void {
						(new VirtualIpService($store))->apply($doc, VirtualIps::draft($doc)['revision']);
					});
					return 'The virtual IP addresses are active.';
				},
			]);
	}

	/**
	 * Save the received sections under the configuration lock, then put each into effect.
	 * @param callable(DOMDocument):void $authorize
	 * @return array{applied:list<string>,pending:list<string>,results:array<string,array{state:string,message:string}>}
	 * @throws \InvalidArgumentException|\DomainException from the receiver; nothing was saved
	 */
	public function receive(ConfigurationStore $store, HaSyncReceiver $receiver, string $json, callable $authorize): array {
		// The grant is checked before the payload is decoded or any account is read; the transaction checks it again under the lock.
		$authorize($store->document());
		$work = static function (DOMDocument $document) use ($authorize, $receiver, $json): array {
			$authorize($document);
			return $receiver->receive($document, $json);
		};
		$users = $this->accounts !== null && in_array(self::USERS, self::flags($json), true);
		$applied = $users ? ($this->accounts)($work) : $store->editDocument($work);
		$results = [];
		foreach ($applied as $flag) {
			if ($flag === self::USERS) {
				$results[$flag] = $users ? ['state' => self::APPLIED, 'message' => 'The FreeBSD accounts follow the received users and groups.']
					: ['state' => self::SAVED, 'message' => 'Saved.'];
			} elseif (isset($this->owners[$flag])) {
				try {
					$results[$flag] = ['state' => self::APPLIED, 'message' => ($this->owners[$flag])($store)];
				} catch (Throwable) {
					$results[$flag] = ['state' => self::FAILED, 'message' => self::FAILURE];
				}
			} else {
				$results[$flag] = ['state' => self::SAVED, 'message' => self::SAVED_ONLY[$flag] ?? 'Saved.'];
			}
		}
		$pending = array_keys(array_filter($results, static fn(array $result): bool => $result['state'] !== self::APPLIED));
		return ['applied' => $applied, 'pending' => $pending, 'results' => $results];
	}

	/** @return list<string> the sections a payload names; an undecodable payload names none (the receiver refuses it) */
	private static function flags(string $json): array {
		$data = json_decode($json, true, 8);
		if (!is_array($data)) {
			return [];
		}
		try {
			return SyncPayload::decode($data)->flags();
		} catch (\InvalidArgumentException) {
			return [];
		}
	}
}
