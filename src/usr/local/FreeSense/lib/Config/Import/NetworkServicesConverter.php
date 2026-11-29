<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use DOMXPath;
use FreeSense\System\Igmpproxy\IgmpProxySettings;
use FreeSense\System\Snmp\SnmpSettings;
use FreeSense\System\Snmp\SnmpSettingsEditor;
use FreeSense\System\Upnp\UpnpSettings;

/**
 * The 1.2 base SNMP daemon (`snmpd`), IGMP proxy (`igmpproxy`) and UPnP IGD & PCP settings
 * (`installedpackages/miniupnpd`, already copied with installedpackages). The elements keep their form. A service that
 * 2.0 cannot run as narrowly as before is imported switched off: SNMP never falls back to listening everywhere, and UPnP
 * never runs with an access list it cannot write exactly.
 */
final class NetworkServicesConverter implements SectionConverter {
	public function sections(): array {
		return ['snmpd', 'igmpproxy'];
	}

	public function convert(ImportContext $context): void {
		$this->snmp($context);
		$this->igmpproxy($context);
		$this->upnp($context);
	}

	private function copy(ImportContext $context, string $name): ?DOMElement {
		$source = $context->section($name);
		if ($source === null || !ImportContext::populated($source)) return null;
		$copy = $context->target->importNode($source, true);
		$context->target->documentElement->appendChild($copy);
		return $copy;
	}

	private static function remove(DOMElement $parent, string $name): void {
		foreach (ImportContext::children($parent, $name) as $child) $parent->removeChild($child);
	}

	private function snmp(ImportContext $context): void {
		$copy = $this->copy($context, 'snmpd');
		if ($copy === null) return;
		// Without a modules element the 1.2 daemon loaded none; keep it that way.
		if (!ImportContext::has($copy, 'modules')) $context->element($copy, 'modules');
		if (!SnmpSettings::fromDocument($context->target)->enabled) return;
		$off = static function (string $reason) use ($context, $copy): void {
			self::remove($copy, 'enable');
			$context->lost(ImportContext::FEATURE, "SNMP agent: $reason It is imported switched off; check Services > SNMP.");
		};
		$settings = SnmpSettings::fromDocument($context->target);
		foreach (['syslocation', 'syscontact', 'rocommunity', 'trapstring', 'trapserver'] as $field) {
			if (!SnmpSettings::safeText($settings->texts[$field])) {
				$off("the value of $field contains characters 2.0 does not write.");
				return;
			}
		}
		if ($settings->texts['rocommunity'] === '' || !SnmpSettings::validPort($settings->texts['pollport'])) {
			$off('it has no read community or no valid polling port.');
			return;
		}
		$choices = SnmpSettingsEditor::bindChoices($context->target);
		$kept = array_values(array_filter($settings->bind, static fn(string $entry): bool => isset($choices[$entry])));
		if ($kept !== $settings->bind) {
			if ($kept === []) {
				$off('none of its bind interfaces exists in 2.0.');
				return;
			}
			self::remove($copy, 'bindip');
			$context->element($copy, 'bindip', implode(',', $kept));
			$context->note('SNMP bind addresses that 2.0 cannot select were removed; the agent listens on the others.');
		}
		$context->note('SNMP ran in 1.2 and runs in 2.0 with the same settings; no firewall rule is added for it.');
	}

	private function igmpproxy(ImportContext $context): void {
		$copy = $this->copy($context, 'igmpproxy');
		if ($copy === null) return;
		$settings = IgmpProxySettings::fromDocument($context->target);
		if (!$settings->enabled) return;
		if (count($settings->resolved($context->target)) !== count($settings->entries)) {
			$context->note('Some IGMP proxy entries name an interface without an address, or repeat one; 2.0 leaves them out of the proxy.');
		}
		$context->warn('IGMP proxy: 2.0 permits the IGMP messages on its upstream and downstream interfaces itself. As in 1.2, the multicast '
			. 'streams need your own firewall rules.');
	}

	private function upnp(ImportContext $context): void {
		$config = UpnpSettings::element($context->target);
		if ($config === null) return;
		$settings = UpnpSettings::fromDocument($context->target);
		if (!$settings->enabled) return;
		if (array_any($settings->acl, static fn(string $entry): bool => UpnpSettings::aclEntry($entry) === null)) {
			self::remove($config, 'enable');
			$context->lost(ImportContext::FEATURE, 'UPnP IGD & PCP: an access list entry is not valid, so the service is imported switched off.');
			return;
		}
		if (count($settings->internalBindings($context->target)) !== count($settings->interfaces)) {
			$context->note('UPnP listens on internal interfaces only; WAN and other uplinks in its interface list are ignored.');
		}
	}
}
