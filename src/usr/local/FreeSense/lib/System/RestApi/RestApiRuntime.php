<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ApplyChanges;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Automatic\ApiListenerPermits;
use Throwable;

/**
 * Put a saved REST API change into effect, as 1.2 did on every save: reconcile the listeners, then load their firewall rules
 * through the firewall engine. The rules are only loaded when nothing else was waiting for Apply Changes before the save, so
 * saving here never activates somebody's unfinished firewall edit; otherwise the operator is told to apply.
 */
final readonly class RestApiRuntime {
	public const string PENDING = 'Apply the pending firewall changes in Firewall > Rules to update the listener rules.';
	public const string FIREWALL = 'The firewall rules of the listeners could not be loaded. Review them in Firewall > Rules.';
	public const string LISTENER = 'A listener could not start. See its state on the Listeners tab and the system log.';

	/** @param ?Closure(ConfigurationStore):ApplyChanges $firewall */
	public function __construct(private ?RestApiListenerService $service = null, private ?Closure $firewall = null) {}

	public function service(): RestApiListenerService {
		return $this->service ?? new RestApiListenerService();
	}

	private function changes(ConfigurationStore $store): ApplyChanges {
		return $this->firewall !== null ? ($this->firewall)($store) : new ApplyChanges($store, PolicyActivation::forStore($store));
	}

	/** Everything of the configuration that the firewall policy takes from this page. */
	private static function rules(DOMDocument $document): string {
		return json_encode([ApiListenerPermits::fromDocument($document)?->input,
			array_map(static fn(RestApiListener $listener): array => [$listener->enable, $listener->port], RestApiListeners::all($document))], JSON_THROW_ON_ERROR);
	}

	/** State before a save, for apply(). @return array{rules:string,pending:bool} */
	public function before(ConfigurationStore $store): array {
		try {
			$pending = $this->changes($store)->status()['changed'];
		} catch (Throwable) {
			$pending = true;
		}
		return ['rules' => self::rules($store->document()), 'pending' => $pending];
	}

	/**
	 * @param array{rules:string,pending:bool} $before
	 * @param Closure(DOMDocument):mixed $authorize
	 * @return list<string> what could not be put into effect
	 */
	public function apply(ConfigurationStore $store, array $before, Closure $authorize, bool $restart = false): array {
		$warnings = [];
		try {
			if (!$this->service()->reconcile($store->document(), force: $restart)) {
				$warnings[] = self::LISTENER;
			}
		} catch (Throwable) {
			$warnings[] = self::LISTENER;
		}
		if (self::rules($store->document()) === $before['rules']) {
			return $warnings;
		}
		try {
			$changes = $this->changes($store);
			$status = $changes->status();
			if ($status['changed']) {
				if ($before['pending'] || $status['sha'] === null) {
					$warnings[] = self::PENDING;
				} else {
					$changes->apply($status['sha'], $authorize);
				}
			}
		} catch (Throwable) {
			$warnings[] = self::FIREWALL;
		}
		return $warnings;
	}
}
