<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Convert a Development 1.2 config.xml into a 2.0 document and say exactly what could not be carried over. */
namespace FreeSense\Config;

use DOMDocument;
use DOMElement;
use FreeSense\Config\Import\ImportContext;
use FreeSense\Config\Import\ImportConverters;
use FreeSense\Config\Import\ImportRefused;
use FreeSense\Config\Import\NativeValidation;
use FreeSense\Config\Import\SectionConverter;
use FreeSense\Config\Import\UnsupportedSettings;
use InvalidArgumentException;

/**
 * The result is never silently different from the source: what 2.0 cannot apply is listed item by item, an import with such
 * items is refused unless the operator chose to continue without them, and the converted document must compile in the native
 * firewall owners. Entry points that replace a configuration also require that the appliance stays manageable (forAppliance).
 */
final class ConfigurationImporter12
{
	/** Top-level sections the 2.0 code reads with their 1.2 structure. Everything else needs a converter (ImportConverters). */
	public const array SUPPORTED = [
		'system', 'interfaces', 'syslog',
		'restapi', 'rrd', 'revision', 'routing6', 'installedpackages', 'lan_management', 'notifications', 'hasync',
		'dhcpdv6', 'kea6', 'dhcrelay', 'dhcrelay6', 'sysctl',
		'ipsec',
		// D4 PPP: links, PPPoE servers, L2TP server, and cron (the PPPoE periodic reset items; other items are kept, not run).
		'ppps', 'pppoes', 'l2tp', 'cron',
		// Services > NTP (Settings, ACLs, Serial GPS, PPS), read by System\Ntp\NtpSettings.
		'ntpd',
		// D5 OpenVPN servers, clients and overrides, and the certificate manager records they (and IPsec) refer to.
		'openvpn', 'ca', 'cert', 'crl',
	];

	/** Bookkeeping that the 2.0 store writes itself. */
	public const array REPLACED = ['version', 'lastchange'];

	/**
	 * The most entries per list the import reads: far above what 2.0 holds. Each entry is checked against the whole
	 * document, so an unbounded file would keep a web request busy for hours.
	 */
	private const array MOST = ['filter/rule' => 5000, 'aliases/alias' => 2000, 'nat/rule' => 1000, 'nat/outbound/rule' => 1000,
		'nat/onetoone' => 1000, 'staticroutes/route' => 1000, 'gateways/gateway_item' => 256, 'gateways/gateway_group' => 128,
		'virtualip/vip' => 1000, 'unbound/hosts' => 2000, 'unbound/domainoverrides' => 1000, 'unbound/acls' => 500];

	/** `system/imported_from` marks an imported configuration: its firewall policy is the operator's, never the factory one. */
	public const string MARKER = 'imported_from';

	/**
	 * Convert, or refuse without side effects.
	 *
	 * @return array{xml: string, report: array{imported: list<string>, replaced: list<string>, unsupported: list<string>, required: list<string>,
	 *     warnings: list<string>, notes: list<string>, version: string}}
	 * @throws ImportRefused when settings cannot be applied and `$withoutUnsupported` is false
	 * @throws InvalidArgumentException when the file cannot be imported at all
	 */
	public static function import(string $xml, bool $withoutUnsupported = false): array
	{
		$result = self::analyse($xml);
		self::requireAcceptable($result['report'], $withoutUnsupported);
		return $result;
	}

	/** Refuse unless nothing is left out, or the operator accepted it and nothing left out widens access. */
	private static function requireAcceptable(array $report, bool $withoutUnsupported): void
	{
		if ($report['required'] !== [] || ($report['unsupported'] !== [] && !$withoutUnsupported)) {
			throw new ImportRefused($report);
		}
	}

	/**
	 * What every entry point that replaces a configuration uses: `import`, and a result that leaves the appliance manageable.
	 */
	public static function forAppliance(string $xml, bool $withoutUnsupported = false): array
	{
		$result = self::analyse($xml);
		self::requireManagement($result['xml']);
		self::requireAcceptable($result['report'], $withoutUnsupported);
		return $result;
	}

	/** Never replace a configuration with one nobody can manage; no choice of the operator overrides this. */
	public static function requireManagement(string $converted): void
	{
		$management = NativeValidation::managementError(ConfigurationDocument::parse($converted));
		if ($management !== null) {
			throw new InvalidArgumentException('The imported appliance could not be managed. ' . $management . ' Nothing was changed.');
		}
	}

	/** Convert and report. The caller must not save the result while `unsupported` is non-empty without asking the operator. */
	public static function analyse(string $xml): array
	{
		$source = self::load($xml);
		$out = new DOMDocument('1.0', 'UTF-8');
		$out->formatOutput = false;
		$root = $out->appendChild($out->createElement('freesense'));
		$root->setAttribute('format', ConfigurationDocument::FORMAT);
		$context = new ImportContext($source, $out);
		foreach (self::MOST as $path => $most) {
			if (count($context->entries($path)) > $most) {
				throw new InvalidArgumentException("The file has more than $most entries in $path. Nothing was changed.");
			}
		}
		$converters = ImportConverters::all();
		$converted = array_merge(...array_map(static fn(SectionConverter $converter): array => $converter->sections(), $converters));
		$report = ['imported' => [], 'replaced' => [], 'unsupported' => [], 'required' => [], 'warnings' => [], 'notes' => [], 'version' => ''];
		$other = [];
		foreach (ImportContext::children($source->documentElement) as $child) {
			$name = $child->tagName;
			if ($name === 'version') {
				$report['version'] = trim($child->textContent);
			}
			if (in_array($name, self::REPLACED, true)) {
				$report['replaced'][] = $name;
			} elseif (in_array($name, $converted, true)) {
				if (ImportContext::populated($child) && !in_array($name, $report['imported'], true)) {
					$report['imported'][] = $name;
				}
			} elseif (in_array($name, self::SUPPORTED, true)) {
				$imported = $root->appendChild($out->importNode($child, true));
				if ($name === 'system') {
					self::markIpv6Policy($imported);
				}
				$report['imported'][] = $name;
			} else {
				$other[] = $child;
			}
		}
		if ($report['imported'] === []) {
			throw new InvalidArgumentException('The file has no configuration sections that FreeSense 2.0 reads.');
		}
		$context->element($context->targetSection('system'), self::MARKER, '1.2');
		foreach ($converters as $converter) {
			$converter->convert($context);
		}
		foreach ($other as $section) {
			UnsupportedSettings::describe($context, $section);
		}
		self::partlySupported($context);
		$result = $out->saveXML();
		$document = ConfigurationDocument::parse($result);
		$error = NativeValidation::error($document);
		if ($error !== null) {
			throw new InvalidArgumentException('The imported settings do not build a firewall policy: ' . $error . ' Nothing was changed.');
		}
		$report['unsupported'] = $context->unsupportedItems();
		$report['required'] = $context->requiredItems();
		$report['warnings'] = $context->warnings();
		$report['notes'] = $context->notes();
		return ['xml' => $result, 'report' => $report];
	}

	/** Settings inside copied sections that no 2.0 owner applies. */
	private static function partlySupported(ImportContext $context): void
	{
		// Installed packages never stop an import: their settings are kept, and the operator installs them again.
		foreach ($context->entries('installedpackages/package') as $package) {
			$context->warn('Package "' . ImportContext::text($package, 'name') . '" is not installed by the import: its settings are kept, and '
				. 'whatever it enforced (block lists, intrusion prevention, services) is NOT active until you install and check it.');
		}
		foreach (['earlyshellcmd' => 'early shell command', 'shellcmd' => 'shell command', 'afterbootupshellcmd' => 'after boot shell command',
			'afterfilterchangeshellcmd' => 'after filter change shell command'] as $element => $label) {
			foreach ($context->entries('system/' . $element) as $command) {
				if (trim($command->textContent) !== '') {
					$context->unsupported("A $label is configured; 2.0 does not run it.");
				}
			}
		}
		foreach ($context->section('dhcpdv6') === null ? [] : ImportContext::children($context->section('dhcpdv6')) as $record) {
			if (str_contains(ImportContext::text($record, 'rainterface'), '_vip') && !in_array(ImportContext::text($record, 'ramode'), ['', 'disabled'], true)) {
				$context->unsupported('Router advertisements on ' . $context->interfaceName($record->tagName)
					. ': the CARP RA Interface is not applied, so both nodes of a high availability pair would advertise.');
			}
		}
		if ($context->entries('cron/item') !== []) {
			$context->note('Of the scheduled (cron) items only the PPPoE periodic resets run; the others are kept and not run.');
		}
	}

	/**
	 * Pinned 1.2 blocks all IPv6 unless `system/ipv6allow` is present; 2.0 allows IPv6 unless the explicit off marker is
	 * recorded (NetworkingSettings::IPV6_OFF). Record the marker so the imported file keeps the pinned behaviour.
	 */
	private static function markIpv6Policy(DOMElement $system): void
	{
		foreach ($system->childNodes as $node) {
			if ($node instanceof DOMElement && in_array($node->tagName, ['ipv6allow', 'noipv6allow'], true)) {
				return;
			}
		}
		$system->appendChild($system->ownerDocument->createElement('noipv6allow'));
	}

	private static function load(string $xml): DOMDocument
	{
		if ($xml === '' || str_contains($xml, "\0") || !preg_match('//u', $xml) || str_contains($xml, '<!DOCTYPE')) {
			throw new InvalidArgumentException('Invalid configuration document.');
		}
		$previous = libxml_use_internal_errors(true);
		try {
			$doc = new DOMDocument();
			if (!$doc->loadXML($xml, LIBXML_NONET) || $doc->doctype !== null) {
				throw new InvalidArgumentException('Malformed configuration XML.');
			}
			$root = $doc->documentElement;
			if (!in_array($root?->tagName, ['freesense', 'pfsense'], true) || $root->namespaceURI !== null) {
				throw new InvalidArgumentException('A Development 1.2 FreeSense or a pfSense configuration is required.');
			}
			$format = $root->getAttribute('format');
			if ($format === ConfigurationDocument::FORMAT) {
				throw new InvalidArgumentException('This configuration is already in the 2.0 format.');
			}
			if ($format !== '' && $format !== '1.2') {
				throw new InvalidArgumentException('Unknown configuration format.');
			}
			if (($doc->encoding !== null && strcasecmp($doc->encoding, 'UTF-8') !== 0)) {
				throw new InvalidArgumentException('Configuration must be UTF-8.');
			}
			return $doc;
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
	}
}
