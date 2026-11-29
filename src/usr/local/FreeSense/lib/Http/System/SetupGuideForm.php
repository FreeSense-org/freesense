<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\AccountsNotApplied;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Http\ApplyChangesForm;
use FreeSense\Http\Accounts\AccountsView;
use FreeSense\Http\Backup\FullAdministrator;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\System\CommandOutput;
use FreeSense\System\GeneralSettings;
use FreeSense\System\SetupGuide\ManagementAddressGuard;
use FreeSense\System\SetupGuide\SetupGuide;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use FreeSense\System\SupervisedDaemon;
use FreeSense\System\TimezoneCatalog;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use Throwable;

/**
 * The Setup Guide (1.2 setup wizard): check the answers of the steps so far without writing anything, finish (one commit, then
 * apply), skip, and keep a changed management address after the restart. Every command takes an administrator with all pages.
 */
enum SetupGuideForm: string implements SystemCommand {
	case Check = 'checkSetupGuide';
	case Finish = 'finishSetupGuide';
	case Skip = 'skipSetupGuide';
	case Confirm = 'confirmSetupGuide';

	public const string PAGE = '/system/setup-guide';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string DENIED = 'The Setup Guide changes the whole system. Only an administrator with all pages may use it.';

	public function path(): string {
		return self::PATH . match ($this) {
			self::Check => '/check', self::Finish => '', self::Skip => '/skip', self::Confirm => '/confirm',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditSetupGuide;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = match ($this) {
			self::Check => ['step' => ['type' => 'enum', 'required' => true, 'choices' => SetupGuide::STEPS, 'label' => 'Step']] + self::answers(),
			self::Finish => ['revision' => ['type' => 'revision', 'required' => true],
				'restart' => ['type' => 'boolean', 'required' => true, 'label' => 'Restart the firewall now']] + self::answers(),
			default => [],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** The questions, by answer name. The owners of the settings validate the values again when they are staged. */
	public static function answers(): array {
		$text = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => true, 'minBytes' => 0,
			'maxBytes' => $max, 'label' => $label] + ($format === null ? [] : ['format' => $format]);
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$choice = static fn(string $label, array $choices): array => ['type' => 'enum', 'required' => true, 'choices' => $choices, 'label' => $label];
		$secret = static fn(string $label, int $max): array => $text($label, $max) + ['sensitive' => true];
		$zones = array_values(array_unique([...(new TimezoneCatalog())->names(), GeneralSettings::DEFAULT_TIMEZONE]));
		sort($zones, SORT_STRING);
		$bits = static fn(int $max): array => array_map('strval', range($max, 1, -1));
		return [
			'mode' => $choice('Use of this system', SetupGuide::MODES), 'confirm_removal' => $flag('Remove the listed settings'),
			'appliance_device' => $text('Network port', 15), 'appliance_type' => $choice('IPv4 Configuration Type', ['dhcp', 'static']),
			'appliance_ip' => $text('IP Address', 15, 'ipv4OrEmpty'), 'appliance_subnet' => $choice('Subnet Mask', $bits(32)),
			'appliance_gateway' => $text('Upstream Gateway', 15, 'ipv4OrEmpty'),
			'hostname' => $text('Hostname', 63, 'dnsLabel'), 'domain' => $text('Domain', 253, 'dnsDomain'),
			'dns_primary' => $text('Primary DNS Server', 45), 'dns_secondary' => $text('Secondary DNS Server', 45),
			'dns_allow_override' => $flag('Override DNS'), 'dns_resolution' => $choice('DNS Resolution Behavior', array_keys(GeneralSettings::DNS_RESOLUTION)),
			'timeserver' => $text('Time server hostname', 2048), 'timezone' => $choice('Timezone', $zones),
			'wan_type' => $choice('Configuration Type', [...SetupGuide::WAN_TYPES, SetupGuide::KEEP]),
			'wan_mac' => $text('MAC Address', 17), 'wan_mtu' => $text('MTU', 5), 'wan_mss' => $text('MSS', 5),
			'wan_ip' => $text('IP Address', 15, 'ipv4OrEmpty'), 'wan_subnet' => $choice('Subnet Mask', $bits(32)),
			'wan_gateway' => $text('Upstream Gateway', 15, 'ipv4OrEmpty'), 'wan_dhcphostname' => $text('DHCP Hostname', 253),
			'pppoe_username' => $text('PPPoE Username', 128), 'pppoe_password' => $secret('PPPoE Password', 128),
			'pppoe_service' => $text('PPPoE Service name', 128), 'pppoe_ondemand' => $flag('PPPoE Dial on demand'),
			'pppoe_idle' => $text('PPPoE Idle timeout', 10, 'digitsOrEmpty'),
			'pptp_username' => $text('PPTP Username', 128), 'pptp_password' => $secret('PPTP Password', 128),
			'pptp_localip' => $text('PPTP Local IP Address', 15, 'ipv4OrEmpty'), 'pptp_localsubnet' => $choice('PPTP Local Subnet', $bits(31)),
			'pptp_remoteip' => $text('PPTP Remote IP Address', 253, 'networkHostOrEmpty'), 'pptp_ondemand' => $flag('PPTP Dial on demand'),
			'pptp_idle' => $text('PPTP Idle timeout', 10, 'digitsOrEmpty'),
			'wan_blockpriv' => $flag('Block private networks from entering via WAN'),
			'wan_blockbogons' => $flag('Block non-Internet routed networks from entering via WAN'),
			'lan_type' => $choice('IPv4 Configuration Type', ['static', 'dhcp', SetupGuide::KEEP]),
			'lan_ip' => $text('LAN IP Address', 15, 'ipv4OrEmpty'), 'lan_subnet' => $choice('Subnet Mask', $bits(31)),
			'password' => $secret('New admin Password', 72), 'password_confirm' => $secret('Confirm admin Password', 72),
		];
	}

	/**
	 * @param ?Closure(): array $devices observed ports
	 * @param ?Closure(string, DOMDocument): list<array{step:string,ok:bool,detail:string}> $apply `general` or `interfaces`
	 * @param ?Closure(): void $restart
	 * @param ?Closure(): bool $drafts whether saved firewall changes wait to be applied
	 */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?Closure $devices = null,
		?Closure $apply = null, ?Closure $restart = null, ?AccountService $accounts = null, ?SnapshotCollector $collector = null, ?Closure $drafts = null): array {
		$permit = static fn(DOMDocument $document) => FullAdministrator::permit($document, $authorize, self::DENIED);
		$marker = new SetupGuideMarker($store->directory);
		$guard = new ManagementAddressGuard($store->directory);
		if ($this === self::Skip || $this === self::Confirm) {
			return $store->withLockedDocument(function (DOMDocument $document) use ($permit, $marker, $guard): array {
				$permit($document);
				if ($this === self::Skip) {
					$marker->clear();
					return ['message' => 'Setup Guide skipped. Run it again from the System menu at any time.'];
				}
				try {
					$guard->confirm();
				} catch (DomainException $error) {
					throw new FormError(409, 'nothing_to_confirm', $error->getMessage());
				}
				return ['message' => 'The new management address is kept.'];
			});
		}
		$permit($store->document());
		$collector ??= new SnapshotCollector();
		$ports = ($devices ?? static fn(): array => $collector->collect()->devices)();
		$wan = new WanAddress($store, $collector);
		$guide = new SetupGuide();
		try {
			if ($this === self::Check) {
				$draft = ConfigurationDocument::parse($store->document()->saveXML());
				$result = $guide->stage($draft, $values, $values['step'], $ports, $wan);
				// Network changes go into effect through a load of the whole saved configuration: the review says what else that takes along.
				if ($values['step'] === 'review') {
					$result['drafts'] = array_intersect(['wan', 'lan', 'network'], $result['changed']) !== []
						&& ($drafts ?? static fn(): bool => self::unappliedFirewall($store))();
				}
				return $result;
			}
			$password = $guide->password($store->document(), $values);
			$result = [];
			$previous = [];
			$oldUrl = null;
			$accounts ??= AccountsView::service($store);
			$accounts->changeWithAdministratorPassword($password, function (DOMDocument $document) use ($permit, $guide, $values, $ports, $wan,
				&$result, &$previous, &$oldUrl): void {
				$permit($document);
				if (!hash_equals($values['revision'], $guide->revision($document))) {
					throw new DomainException('The settings changed while the guide was open. Reload the guide and check your answers.');
				}
				$previous = ManagementAddressGuard::sections($document, SetupGuide::APPLIANCE_SECTIONS);
				$oldUrl = WebUiSettings::resolve($document)->url();
				$removes = $values['mode'] === 'appliance' ? $guide->current($document, $ports)['facts']['removes'] : [];
				$result = $guide->stage($document, $values, 'review', $ports, $wan);
				if ($removes !== [] && !$values['confirm_removal']) {
					throw new InvalidField('confirm_removal', 'Confirm that the listed settings may be removed.');
				}
				$previous = array_intersect_key($previous, array_flip($result['sections']));
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		} catch (AccountsNotApplied $error) {
			throw new FormError(500, 'accounts_not_applied', $error->getMessage());
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		}
		$saved = $store->document();
		if ($result['moves']) {
			$guard->record($previous, $saved, $oldUrl, $result['url']);
		}
		$marker->clear();
		$apply ??= $this->applier($store, $authorize);
		$steps = in_array('general', $result['changed'], true) ? $apply('general', $saved) : [];
		// A changed LAN address and a new PPP link are applied by the next start, which also rebuilds the firewall rules.
		if (!$result['restart'] && array_intersect(['wan', 'lan'], $result['changed']) !== []) {
			array_push($steps, ...$apply('interfaces', $saved));
		}
		$restarting = false;
		if ($result['restart'] && $values['restart']) {
			try {
				($restart ?? self::scheduleRestart(...))();
				$restarting = true;
			} catch (Throwable) {
				$steps[] = ['step' => 'restart', 'ok' => false, 'detail' => 'The restart could not be started. Restart from Diagnostics > Reboot or the console.'];
			}
		}
		return ['changed' => $result['changed'], 'url' => $result['url'], 'moves' => $result['moves'], 'restart' => $result['restart'],
			'restarting' => $restarting, 'steps' => $steps, 'minutes' => ManagementAddressGuard::MINUTES];
	}

	/** The apply paths of General Setup and of the interface pages, reported step by step. */
	private function applier(ConfigurationStore $store, callable $authorize): Closure {
		return static function (string $area, DOMDocument $document) use ($store, $authorize): array {
			try {
				$answer = $area === 'general'
					? GeneralSetupForm::Apply->execute($store, ['revision' => GeneralSettings::fromDocument($document)->revision()], $authorize)
					: ApplyChangesForm::Interfaces->execute($store, ['action' => 'apply'], $authorize);
				return [['step' => $area, 'ok' => true, 'detail' => (string)($answer['message'] ?? '')]];
			} catch (Throwable $error) {
				return [['step' => $area, 'ok' => false, 'detail' => $error instanceof FormError ? $error->getMessage() : 'The settings are saved but could not be applied.']];
			}
		};
	}

	/**
	 * True when the saved configuration compiles to something else than the confirmed firewall policy: rule, NAT or alias edits
	 * that were never applied. An appliance that never confirmed a policy has none. A policy that cannot be inspected counts as true.
	 */
	private static function unappliedFirewall(ConfigurationStore $store): bool {
		try {
			$status = PolicyActivation::forStore($store)->status();
		} catch (Throwable) {
			return true;
		}
		$saved = $status['configured_sha256'];
		return $status['last_confirmed_sha256'] !== null && ($saved === null || ($saved !== $status['active_sha256'] && $saved !== $status['last_confirmed_sha256']));
	}

	/** After the answer has left: daemon(8) detaches, so the restart outlives the web server. */
	private static function scheduleRestart(): void {
		$result = CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/bin/sh', '-c', 'sleep 5; exec /sbin/shutdown -r now']));
		if ($result->exitCode !== 0) {
			throw new \RuntimeException('The restart could not be scheduled.');
		}
	}
}
