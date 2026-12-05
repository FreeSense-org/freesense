<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ApplyChanges;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\Routing\IpForwarding;
use FreeSense\Network\Routing\Ipv4Router;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Status > Filter Reload (pinned status_filter_reload.php): load the saved firewall configuration into the running packet filter
 * again. The engine compiles it, loads it natively and reads it back; a refused load keeps the running rules. Like the pinned
 * "reload filter", forwarding is started afterwards when there is a WAN to route to.
 */
enum FilterReloadForm: string implements SystemCommand {
	case Reload = 'reloadFilter';

	public const string PAGE = '/status/filter-reload';
	public const string PATH = '/api/v1' . self::PAGE . '/run';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::RunFilterReload;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => []];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/** The engine of this store. */
	public static function changes(ConfigurationStore $store): ApplyChanges {
		return new ApplyChanges($store, PolicyActivation::forStore($store), afterApply: static function () use ($store): void {
			$switch = new IpForwarding();
			if (!$switch->enabled() && DefaultPolicy::hasWan($store->document())) {
				(new Ipv4Router(PolicyActivation::forStore($store), $switch))->start();
			}
		});
	}

	/** @param ?Closure(ConfigurationStore): ApplyChanges $engine the filter engine of the store (a test replaces it) */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?Closure $engine = null): array {
		$authorize($store->document());
		$changes = ($engine ?? self::changes(...))($store);
		try {
			$status = $changes->status();
			if ($status['sha'] === null) {
				throw new DomainException($status['error'] ?? 'The saved configuration does not compile.');
			}
			$result = $changes->apply($status['sha'], Closure::fromCallable($authorize));
		} catch (DomainException | InvalidArgumentException $error) {
			throw new FormError(409, 'reload_refused', $error->getMessage());
		} catch (FormError $error) {
			throw $error;
		} catch (RuntimeException | Throwable) {
			throw new FormError(503, 'reload_failed', 'The filter could not be reloaded; the running rules stay active.');
		}
		return ['message' => 'The filter has been reloaded.'] + array_diff_key($result, ['message' => 1]);
	}
}
