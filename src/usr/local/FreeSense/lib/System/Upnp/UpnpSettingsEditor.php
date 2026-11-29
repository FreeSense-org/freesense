<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Upnp;

use DomainException;
use DOMDocument;
use DOMElement;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Firewall\Shaper\ShaperReferences;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * The one writer of `installedpackages/miniupnpd/config`: validates as the pinned validate_form_miniupnpd() and writes the
 * 1.2 element names and value forms. The shaper queue (`upnpqueue`) must name an ALTQ queue; a saved name that no longer exists is kept.
 */
final class UpnpSettingsEditor {
	public static function revision(DOMDocument $document): string {
		return hash('sha256', (string)UpnpSettings::element($document)?->C14N());
	}

	/** @return array<string,string> role => label: the interfaces the External Interface field offers */
	public static function externalChoices(DOMDocument $document): array {
		try {
			return self::labels(InterfaceBinding::selectableBindings($document));
		} catch (InvalidArgumentException) {
			return [];
		}
	}

	/** @return array<string,string> role => label: internal interfaces only, so the daemon can never listen on WAN */
	public static function internalChoices(DOMDocument $document): array {
		try {
			return self::labels(InterfaceBinding::selectableInternalBindings($document));
		} catch (InvalidArgumentException) {
			return [];
		}
	}

	/** @param array<string,InterfaceBinding> $bindings */
	private static function labels(array $bindings): array {
		$choices = [];
		foreach ($bindings as $role => $binding) $choices[$role] = $binding->field('descr') ?: strtoupper($role);
		return $choices;
	}

	/** @param array<string,mixed> $f */
	public static function save(DOMDocument $document, string $revision, array $f): void {
		if (!hash_equals(self::revision($document), $revision)) throw new DomainException('The UPnP settings changed. Refresh before saving.');
		if ($f['enable'] && !$f['enable_upnp'] && !$f['enable_natpmp']) {
			throw new InvalidField('enable_upnp', "At least one of 'UPnP IGD' or 'PCP/NAT-PMP' must be allowed.");
		}
		if (!isset(self::externalChoices($document)[$f['ext_iface']])) {
			throw new InvalidField('ext_iface', 'Select an enabled interface as the external interface.');
		}
		$internal = self::internalChoices($document);
		$interfaces = array_values($f['iface_array']);
		if ($f['enable'] && $interfaces === []) throw new InvalidField('iface_array', 'Select one or more internal interfaces.');
		foreach ($interfaces as $role) {
			if ($role === $f['ext_iface']) throw new InvalidField('iface_array', 'You cannot select the external interface as an internal interface.');
			if (!isset($internal[$role])) {
				throw new InvalidField('iface_array', 'Only internal interfaces may be selected: it is a security risk to offer port mapping on WAN.');
			}
		}
		$line = static function (string $field) use ($f): string {
			$value = trim((string)($f[$field] ?? ''));
			if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1) throw new InvalidField($field, 'The value must not contain line breaks or control characters.');
			return $value;
		};
		$override = $line('overridewanip');
		if ($override !== '' && filter_var($override, FILTER_VALIDATE_IP) === false) {
			throw new InvalidField('overridewanip', "Enter a valid IP address in the 'Override WAN Address' field.");
		}
		$speeds = ['download' => $line('download'), 'upload' => $line('upload')];
		foreach ($speeds as $field => $value) {
			if ($value !== '' && (preg_match('/\A[0-9]{1,9}\z/', $value) !== 1 || (int)$value <= 0)) {
				throw new InvalidField($field, 'Enter a speed greater than 0 in kbit/s.');
			}
		}
		if (($speeds['download'] === '') !== ($speeds['upload'] === '')) {
			throw new InvalidField($speeds['download'] === '' ? 'download' : 'upload', 'Fill in both the download and the upload speed.');
		}
		$stunHost = $line('stun_host');
		$stunPort = $line('stun_port');
		if ($f['enable_stun']) {
			if ($stunHost === '' || !TextFormat::NetworkHost->accepts($stunHost)) {
				throw new InvalidField('stun_host', "A valid IP address or host name for 'STUN Server' must be specified.");
			}
			if ($stunPort !== '' && (preg_match('/\A[1-9][0-9]{0,4}\z/', $stunPort) !== 1 || (int)$stunPort > 65535)) {
				throw new InvalidField('stun_port', "A valid port number for 'STUN Port' must be specified.");
			}
		} elseif ($stunHost !== '' && !TextFormat::NetworkHost->accepts($stunHost)) {
			throw new InvalidField('stun_host', "A valid IP address or host name for 'STUN Server' must be specified.");
		}
		$url = $line('presentationurl');
		if ($url !== '' && preg_match('~\Ahttps?://[^\s"\']+\z~i', $url) !== 1) {
			throw new InvalidField('presentationurl', 'Enter an http or https URL.');
		}
		$model = $line('modelnumber');
		$queue = array_key_exists('upnpqueue', $f) ? $line('upnpqueue') : null;
		if ($queue !== null && $queue !== '' && !isset(ShaperReferences::queueNames($document)[$queue])
			&& $queue !== UpnpSettings::fromDocument($document)->texts['upnpqueue']) {
			throw new InvalidField('upnpqueue', 'You must specify a valid traffic shaping queue.');
		}
		$acl = [];
		foreach (array_values($f['acl']) as $index => $row) {
			if (trim((string)$row) === '') continue;
			$acl[] = UpnpSettings::aclEntry((string)$row) ?? throw new InvalidField('acl',
				'ACL entry ' . ($index + 1) . ': use [allow or deny] [ext port or range] [IPv4 address or CIDR] [int port or range].');
		}
		if (count($acl) > UpnpSettings::MAX_ACL) throw new InvalidField('acl', 'Enter at most ' . UpnpSettings::MAX_ACL . ' ACL entries.');

		if ($document->documentElement === null) throw new DomainException('The configuration is empty.');
		$section = ConfigSection::create($document, 'installedpackages', 'miniupnpd', 'config');
		$on = static fn(string $name): string => $f[$name] ? 'on' : '';
		$values = ['enable' => $on('enable'), 'enable_upnp' => $on('enable_upnp'), 'enable_natpmp' => $on('enable_natpmp'),
			'ext_iface' => (string)$f['ext_iface'], 'iface_array' => implode(',', $interfaces), 'enable_stun' => $on('enable_stun'),
			'stun_host' => $stunHost, 'stun_port' => $stunPort, 'overridewanip' => $override, 'download' => $speeds['download'],
			'upload' => $speeds['upload'], 'presentationurl' => $url, 'modelnumber' => $model, 'logpackets' => $on('logpackets'),
			'sysuptime' => $on('sysuptime'), 'permdefault' => $on('permdefault')];
		if ($queue !== null) $values['upnpqueue'] = $queue;
		foreach ($values as $name => $value) $section->set($name, $value);
		$config = UpnpSettings::element($document) ?? throw new DomainException('The UPnP settings section is missing.');
		foreach (iterator_to_array($config->childNodes) as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'row') $config->removeChild($child);
		}
		foreach ($acl as $entry) {
			$config->appendChild($document->createElement('row'))->appendChild($document->createElement('permuser'))
				->appendChild($document->createTextNode($entry));
		}
	}
}
