<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Packages;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\ServiceActivation;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Firewall\Automatic\PackageHook;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The one save path of a package's firewall hook: the package's own page calls it after it has authorised the operator.
 * The choices are validated against the package's declaration and the assigned interfaces, the whole compiler input is built
 * once inside the configuration transaction (so a conflict with another package refuses the save), and then the confirmed
 * firewall policy is loaded again with the hooks only (ServiceActivation): unapplied rule, NAT and alias edits stay drafts.
 */
final class PackageHookChange {
	/**
	 * @param array<string,list<string>> $redirects redirect id => assigned interface roles ('lan', 'opt1' ...)
	 * @param callable(DOMDocument):void $authorize the caller's grant check, run under the lock before the firewall changes
	 * @return ?string null when the firewall runs the saved hook, else why it does not (the settings stay saved)
	 */
	public static function save(ConfigurationStore $store, callable $authorize, string $package, bool $enable, array $redirects,
		?PolicyActivation $firewall = null): ?string {
		$prefix = getenv('FREESENSE_PACKAGE_PREFIX') ?: PackageHook::PREFIX;
		$declaration = (PackageRegistration::installed($prefix)[$package] ?? null)?->pfHook
			?? throw new InvalidArgumentException('This package declares no firewall hook.');
		$store->editDocument(static function (DOMDocument $doc) use ($authorize, $package, $declaration, $enable, $redirects, $prefix): array {
			$authorize($doc);
			$roles = array_keys(InterfaceBinding::selectableInternalBindings($doc));
			PackageHookSettings::fromDocument($doc)->with($package, $declaration, $enable, $redirects, $roles)->write($doc);
			// Everything the compiler will need, including a port another package already redirects, is checked before the commit.
			PackageHook::fromDocument($doc, $prefix);
			return [];
		});
		return ServiceActivation::apply($store, $authorize, [ServiceRules::PACKAGE_HOOK], $firewall);
	}

	/** Remove a package's choices (its uninstall step); the next firewall activation drops the hook. @return ?string as save() */
	public static function forget(ConfigurationStore $store, callable $authorize, string $package, ?PolicyActivation $firewall = null): ?string {
		$store->editDocument(static function (DOMDocument $doc) use ($authorize, $package): array {
			$authorize($doc);
			PackageHookSettings::fromDocument($doc)->without($package)->write($doc);
			return [];
		});
		return ServiceActivation::apply($store, $authorize, [ServiceRules::PACKAGE_HOOK], $firewall);
	}
}
