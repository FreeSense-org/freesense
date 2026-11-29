<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\Service\PortalRuntime;
use FreeSense\CaptivePortal\Service\PortalService;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use FreeSense\Firewall\Automatic\CaptivePortalPolicy;
use FreeSense\Http\FormError;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use Throwable;

/**
 * One saved change to a zone: authorize, check the zone revision, edit under the configuration lock, then bring the firewall
 * and the portal service up to date. A failure after the save is reported with the save, never losing it.
 */
final class PortalChange {
	/** @return array<string,array<string,mixed>> */
	public static function identity(): array {
		return ['zone' => ['type' => 'string', 'required' => true, 'minBytes' => 2, 'maxBytes' => 32, 'label' => 'Zone name'],
			'revision' => ['type' => 'revision', 'required' => true]];
	}

	/**
	 * @param Closure(DOMDocument,string):array<string,mixed> $edit returns the reply data; `warnings` is a list of strings
	 * @param bool $apply bring the running portal up to date
	 * @param bool $firewall also activate the firewall again when its portal rules did not change (retries a failed activation)
	 */
	public static function save(ConfigurationStore $store, array $values, callable $authorize, Closure $edit, string $saved = 'Settings saved.',
		bool $apply = true, bool $firewall = false): array {
		$zone = (string)$values['zone'];
		$before = null;
		$result = self::run(static fn(): array => $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize, $edit, $zone, &$before): array {
			$authorize($doc);
			PortalConfig::zone($doc, $zone);
			if (!hash_equals(PortalConfig::revision($doc, $zone), (string)$values['revision'])) {
				throw new DomainException('The zone changed in the meantime. Reload the page and try again.');
			}
			$before = self::policy($doc);
			return $edit($doc, $zone);
		}));
		$warnings = $result['warnings'] ?? [];
		unset($result['warnings']);
		if ($apply) $warnings = [...$warnings, ...self::apply($store, $zone, $before, $firewall)];
		return ['message' => trim($saved . ' ' . implode(' ', $warnings))] + $result;
	}

	/** Map the owners' refusals to the form error envelope. */
	public static function run(Closure $operation, array $fields = []): array {
		try {
			return $operation();
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage(), [$error->field => $error->getMessage()]);
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $fields, $error->getMessage());
		}
	}

	private static function policy(DOMDocument $doc): string {
		try {
			return json_encode(CaptivePortalPolicy::fromDocument($doc)?->input, JSON_THROW_ON_ERROR);
		} catch (InvalidArgumentException) {
			return '';
		}
	}

	/**
	 * The firewall carries the enforcement, so it is activated first when the portal's part of the policy changed.
	 * @return list<string> what could not be applied
	 */
	public static function apply(ConfigurationStore $store, string $zone, ?string $before, bool $firewall = false): array {
		if (PHP_OS !== 'FreeBSD') return [];
		$problems = [];
		$doc = $store->document();
		$element = PortalConfig::zones($doc)[$zone] ?? null;
		// An enabled zone is always checked: the switch does nothing when the confirmed policy already enforces it.
		if (self::policy($doc) !== $before || ($element !== null && PortalConfig::has($element, 'enable'))) {
			$problems = self::enforce(PolicyActivation::forStore($store), $store, $zone);
		}
		try {
			PortalService::forStore($store)->apply($zone);
		} catch (Throwable $error) {
			$problems[] = 'The portal service reported: ' . $error->getMessage();
		}
		return $problems;
	}

	/**
	 * Load the saved portal rules into the confirmed policy. When that fails for an enabled zone, its clients must not stay
	 * unrestricted: the zone is closed (no traffic beyond the firewall itself) until a later save or Apply Changes succeeds.
	 * @param ?Closure(Notice):void $notify
	 * @return list<string> what could not be applied
	 */
	public static function enforce(PolicyActivation $firewall, ConfigurationStore $store, string $zone, ?Closure $notify = null): array {
		try {
			$firewall->reconcileServices(static fn(DOMDocument $doc, SavedCandidate $confirmed): SavedCandidate
				=> ServiceRules::saved($doc, $confirmed, ServiceRules::PORTAL));
			return [];
		} catch (Throwable $error) {
			$reason = $error->getMessage();
		}
		$element = PortalConfig::zones($store->document())[$zone] ?? null;
		if ($element === null || !PortalConfig::has($element, 'enable')) {
			return ['The firewall was not updated, so the portal rules are not as saved: ' . $reason];
		}
		$blocked = false;
		try {
			$firewall->reconcileServices(static function (DOMDocument $doc, SavedCandidate $confirmed) use ($zone, &$blocked): SavedCandidate {
				$next = ServiceRules::closedZone($doc, $confirmed, $zone);
				$blocked = $next->portal !== null && array_any($next->portal->input['zones'], static fn(array $row): bool => isset($row['closed']));
				return $next;
			});
		} catch (Throwable) {
			$blocked = false;
		}
		$message = $blocked
			? "The portal rules of zone $zone could not be loaded. Its interfaces are closed: clients reach nothing beyond the firewall until the rules load. $reason"
			: "The captive portal zone $zone is NOT enforced: its clients are not restricted. Repair the firewall and save the zone again. $reason";
		$notice = Notice::create(Severity::Critical, $blocked ? 'Captive portal zone closed' : 'Captive portal zone not enforced', substr($message, 0, 4000),
			time(), 'firewall');
		try {
			($notify ?? static function (Notice $added): void { NoticeInbox::standard()->add($added); })($notice);
		} catch (Throwable) {
			// The reply and the syslog line still carry it.
		}
		syslog(LOG_CRIT, 'FreeSense: ' . $message);
		return [$message];
	}

	/** Runtime state for the pages and status actions; null off the appliance. */
	public static function runtime(ConfigurationStore $store): ?PortalRuntime {
		return PHP_OS === 'FreeBSD' ? PortalRuntime::forStore($store) : null;
	}
}
