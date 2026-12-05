<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Packages;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The operator's choices for the firewall hooks of Optional Packages: one JSON document in `installedpackages/pfhook`,
 * `{"<package id>": {"enable": true, "redirects": {"<redirect id>": ["lan", "opt1"]}}}`. A package is inactive until an
 * entry with `enable` exists; a redirect is inactive without interfaces. Interfaces are assigned internal roles (LAN, OPT), never device names and never the WAN.
 *
 * The package's own save path calls with() and write() inside its configuration transaction and then activates the
 * firewall (ServiceActivation with ServiceRules::PACKAGE_HOOK). Nothing here reaches the packet filter by itself.
 */
final readonly class PackageHookSettings {
	public const int MAX_BYTES = 65536;
	public const int MAX_PACKAGES = 16;
	public const int MAX_INTERFACES = 16;

	/**
	 * `declaration` is the canonical declaration the package had when the operator last saved its choices. It keeps the package's block
	 * rules in force when its registration is missing later (uninstalled without removal, damaged): see PackageHook::fromDocument().
	 * @param array<string,array{enable:bool,redirects:array<string,list<string>>,declaration?:array}> $packages
	 */
	private function __construct(public array $packages) {}

	private static function section(DOMDocument $doc, bool $create = false): ?DOMElement {
		$parent = $doc->documentElement;
		foreach (['installedpackages', 'pfhook'] as $name) {
			$next = XmlFields::child($parent, $name);
			if ($next === null && !$create) return null;
			$parent = $next ?? $parent->appendChild($doc->createElement($name));
		}
		return $parent;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		$text = $section === null ? '' : XmlFields::text($section);
		return $text === '' ? new self([]) : self::fromJson($text);
	}

	public static function fromJson(string $text): self {
		$saved = strlen($text) <= self::MAX_BYTES ? json_decode($text, true, 8) : null;
		if (!is_array($saved) || ($saved !== [] && array_is_list($saved)) || count($saved) > self::MAX_PACKAGES) {
			throw new InvalidArgumentException('Invalid saved package firewall hook settings.');
		}
		$packages = [];
		foreach ($saved as $id => $entry) {
			$id = (string)$id;
			if (is_array($entry) && array_keys($entry) === ['enable', 'redirects', 'declaration']) {
				$declaration = PackageHookDeclaration::fromCanonical($id, $entry['declaration']);
				unset($entry['declaration']);
			} else {
				$declaration = null;
			}
			if (!PackageHookDeclaration::validPackageId($id) || !is_array($entry) || array_keys($entry) !== ['enable', 'redirects']
				|| !is_bool($entry['enable']) || !is_array($entry['redirects']) || ($entry['redirects'] !== [] && array_is_list($entry['redirects']))
				|| count($entry['redirects']) > PackageHookDeclaration::MAX_REDIRECTS) {
				throw new InvalidArgumentException('Invalid saved package firewall hook settings.');
			}
			$redirects = [];
			foreach ($entry['redirects'] as $redirect => $roles) {
				$redirect = (string)$redirect;
				if (preg_match('/\A[a-z][a-z0-9]{0,11}\z/D', $redirect) !== 1 || !is_array($roles) || !array_is_list($roles) || $roles === []
					|| count($roles) > self::MAX_INTERFACES
					|| array_any($roles, static fn(mixed $role): bool => !is_string($role) || !InterfaceBinding::validInternalRole($role))) {
					throw new InvalidArgumentException('Invalid saved package firewall hook redirect.');
				}
				$roles = array_values(array_unique($roles));
				sort($roles, SORT_STRING);
				$redirects[$redirect] = $roles;
			}
			ksort($redirects, SORT_STRING);
			$packages[$id] = ['enable' => $entry['enable'], 'redirects' => $redirects] + ($declaration === null ? [] : ['declaration' => $declaration]);
		}
		ksort($packages, SORT_STRING);
		return new self($packages);
	}

	/**
	 * The settings with one package changed, checked against its declaration and the assigned interface roles.
	 * @param array{tables:array,blocks:array,redirects:array<string,array>} $declaration PackageHookDeclaration::parse() of the package
	 * @param array<string,list<string>> $redirects redirect id => interface roles
	 * @param list<string> $roles the roles of the enabled, uniquely assigned interfaces
	 */
	public function with(string $package, array $declaration, bool $enable, array $redirects, array $roles): self {
		if (!PackageHookDeclaration::validPackageId($package)) {
			throw new InvalidArgumentException('Invalid package id.');
		}
		foreach ($redirects as $id => $chosen) {
			if (!isset($declaration['redirects'][$id]) || !is_array($chosen) || !array_is_list($chosen)
				|| array_diff($chosen, $roles) !== []) {
				throw new InvalidArgumentException('Choose assigned interfaces for the redirects the package declares.');
			}
		}
		$packages = $this->packages;
		$packages[$package] = ['enable' => $enable, 'redirects' => array_filter($redirects, static fn(array $chosen): bool => $chosen !== []), 'declaration' => $declaration];
		return self::fromJson(json_encode($packages, JSON_THROW_ON_ERROR));
	}

	public function without(string $package): self {
		$packages = $this->packages;
		unset($packages[$package]);
		return new self($packages);
	}

	public function write(DOMDocument $doc): void {
		if ($this->packages === []) {
			$section = self::section($doc);
			$section?->parentNode?->removeChild($section);
			return;
		}
		$json = json_encode($this->packages, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
		if (strlen($json) > self::MAX_BYTES) {
			throw new InvalidArgumentException('The package firewall hook settings are too large.');
		}
		$section = self::section($doc, true);
		$section->textContent = $json;
	}
}
