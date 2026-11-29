<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\CaptivePortal\Voucher\VoucherKeys;
use InvalidArgumentException;

/**
 * The 1.2 `captiveportal` and `voucher` sections. The elements keep their form. Whatever would leave an enabled zone's
 * clients unfiltered refuses the import; whatever only fails closed (no server, no certificate, no address) is warned.
 */
final class CaptivePortalConverter implements SectionConverter {
	public function sections(): array {
		return ['captiveportal', 'voucher'];
	}

	public function convert(ImportContext $context): void {
		$zones = $context->section('captiveportal');
		$assigned = [];
		foreach (ImportContext::children($context->targetSection('interfaces')) as $interface) $assigned[$interface->tagName] = $interface;
		$ids = [];
		$next = 2;
		foreach ($zones === null ? [] : ImportContext::children($zones) as $source) {
			$next = max($next, (int)ImportContext::text($source, 'zoneid') + 2);
		}
		$names = [];
		foreach ($zones === null ? [] : ImportContext::children($zones) as $source) {
			if (!ImportContext::populated($source)) continue;
			$name = $source->tagName;
			$enabled = ImportContext::has($source, 'enable');
			if (!PortalConfig::validName($name) || isset($names[$name])) {
				$context->lost($enabled ? ImportContext::ACCESS : ImportContext::FEATURE, "Captive Portal zone \"$name\" has a name 2.0 cannot use.");
				continue;
			}
			$roles = array_values(array_filter(explode(',', ImportContext::text($source, 'interface'))));
			if ($enabled && array_any($roles, static fn(string $role): bool => !isset($assigned[$role]))) {
				$context->lost(ImportContext::ACCESS, "Captive Portal zone \"$name\" filters an interface that is not imported: its clients would get access without signing in.");
				continue;
			}
			$names[$name] = true;
			$zone = $context->targetSection('captiveportal')->appendChild($context->target->importNode($source, true));
			$id = (int)ImportContext::text($source, 'zoneid');
			if ($id < 1 || $id > 57000 || isset($ids[$id])) {
				$id = $next;
				$next += 2;
				PortalConfig::set($zone, 'zoneid', (string)$id);
			}
			$ids[$id] = true;
			$this->zone($context, $zone, $name, $enabled ? $roles : [], $assigned);
		}
		$this->vouchers($context, $names);
	}

	/** @param list<string> $roles the interfaces of an enabled zone @param array<string,DOMElement> $assigned */
	private function zone(ImportContext $context, DOMElement $zone, string $name, array $roles, array $assigned): void {
		foreach ($roles as $role) {
			if (filter_var(ImportContext::text($assigned[$role], 'ipaddr'), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
				$context->warn("Captive Portal zone \"$name\": interface {$context->interfaceName($role)} has no static IPv4 address, so 2.0 blocks all traffic from it.");
			}
		}
		foreach (PortalRecords::cases() as $kind) {
			foreach (PortalConfig::records($zone, $kind->value) as $record) {
				if ($kind->usable($record)) continue;
				$blocking = $kind === PortalRecords::Mac && ($record['action'] ?? '') === 'block';
				$context->lost($blocking ? ImportContext::BLOCK : ImportContext::FEATURE,
					"Captive Portal zone \"$name\": the " . ($blocking ? 'blocked' : 'allowed') . ' entry "' . ImportContext::plain($record[$kind->key()] ?? '', 60) . '" is not valid and is not applied.');
			}
		}
		$servers = [];
		$source = $context->section('system');
		foreach ($source === null ? [] : ImportContext::children($source) as $child) {
			if ($child->tagName === 'authserver') $servers[ImportContext::text($child, 'name')] = $child;
		}
		foreach (['auth_server', 'auth_server2'] as $field) {
			foreach (array_filter(explode(',', ImportContext::text($zone, $field))) as $selected) {
				$server = explode(' - ', $selected, 2)[1] ?? $selected;
				if ($server === 'Local Database') continue;
				if (!isset($servers[$server])) {
					$context->warn("Captive Portal zone \"$name\": authentication server \"$server\" does not exist; those sign-ins are refused.");
				} elseif (str_starts_with(ImportContext::text($servers[$server], 'radius_protocol'), 'MSCHAP')) {
					$context->warn("Captive Portal zone \"$name\": server \"$server\" uses MS-CHAP, which 2.0 cannot send yet; choose PAP or MD5-CHAP.");
				}
			}
		}
		if (ImportContext::has($zone, 'httpslogin')) {
			$certificates = [];
			foreach ($context->entries('cert') as $certificate) $certificates[ImportContext::text($certificate, 'refid')] = true;
			if (!isset($certificates[ImportContext::text($zone, 'certref')])) {
				$context->warn("Captive Portal zone \"$name\": the HTTPS certificate does not exist, so the sign-in page cannot start; clients stay blocked.");
			}
		}
		foreach (['htmltext', 'errtext', 'logouttext'] as $page) {
			$stored = PortalConfig::child($zone, 'page');
			$bytes = base64_decode(PortalConfig::text($stored, $page), true);
			if ($bytes !== false && str_contains($bytes, '<?')) {
				$context->warn("Captive Portal zone \"$name\": a custom page contains PHP code, which 2.0 does not run. Replace it with a page that uses the placeholders.");
				break;
			}
		}
		foreach (PortalConfig::records($zone, 'element') as $element) {
			if (!isset($element['content'])) {
				$context->warn("Captive Portal zone \"$name\": the image \"" . ImportContext::plain($element['name'] ?? '', 60) . '" is not part of the file; upload it again.');
			}
		}
		if (ImportContext::has($zone, 'enablebackwardsync')) {
			$context->warn("Captive Portal zone \"$name\": connected users and vouchers are not synchronized between nodes in 2.0 yet.");
		}
	}

	/** @param array<string,true> $names the imported zones */
	private function vouchers(ImportContext $context, array $names): void {
		$section = $context->section('voucher');
		foreach ($section === null ? [] : ImportContext::children($section) as $source) {
			if (!ImportContext::populated($source)) continue;
			$name = $source->tagName;
			if (!isset($names[$name])) {
				$context->note('Voucher settings without a Captive Portal zone are not carried over.');
				continue;
			}
			$voucher = $context->targetSection('voucher')->appendChild($context->target->importNode($source, true));
			if (!ImportContext::has($voucher, 'enable')) continue;
			try {
				VoucherKeys::publicKey((string)base64_decode(ImportContext::text($voucher, 'publickey'), true));
			} catch (InvalidArgumentException) {
				$context->warn("Captive Portal zone \"$name\": the voucher public key cannot be read, so vouchers are refused.");
			}
		}
	}
}
