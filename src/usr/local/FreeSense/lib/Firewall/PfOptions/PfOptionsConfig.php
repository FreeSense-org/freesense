<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\AliasResolutionInterval;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use FreeSense\Firewall\Automatic\BogonTables;
use FreeSense\Firewall\Automatic\Ipv6Blocking;
use InvalidArgumentException;

/**
 * The saved packet filter options of System > Advanced > Firewall & NAT, kept under /freesense/system with the element names
 * of the pinned Development system. Reading is tolerant (a stored value that is not a valid number is ignored, as the pinned
 * system ignored it); saving validates everything first, touches only the elements whose value changes and leaves every other
 * byte of the document alone.
 */
final class PfOptionsConfig {
	private const array FLAGS = ['scrubnodf' => 'enabled', 'scrubrnid' => 'enabled', 'disablescrub' => 'yes', 'disablefilter' => 'enabled',
		'disablereplyto' => 'yes', 'enablebinatreflection' => 'yes',
		'enablenatreflectionhelper' => 'yes', 'maxmss_enable' => 'yes', 'vpn_scrubnodf' => 'yes', 'vpn_fragment_reassemble' => 'yes', 'no_apipa_block' => 'enabled', 'allow_nat64_prefix_override' => 'yes',
		'disable_auto_floating_states' => 'yes', 'disablevpnrules' => 'yes', 'disablenegate' => 'yes'];
	public const array REFLECTION_MODES = ['disable', 'proxy', 'purenat'];
	public const int MSS_MIN = 576;
	public const int MSS_MAX = 65535;
	public const int MSS_DEFAULT = 1400;

	/** Every form field of the page in order, with its kind. */
	public static function fields(): array {
		$fields = ['revision' => 'revision', 'scrubnodf' => 'flag', 'scrubrnid' => 'flag', 'disablescrub' => 'flag', 'maxmss_enable' => 'flag', 'maxmss' => 'mss',
			'vpn_scrubnodf' => 'flag', 'vpn_fragment_reassemble' => 'flag',
			'natreflection' => 'enum', 'reflectiontimeout' => 'number', 'enablebinatreflection' => 'flag', 'enablenatreflectionhelper' => 'flag', 'allow_nat64_prefix_override' => 'flag', 'optimization' => 'enum', 'statepolicy' => 'enum',
			'adaptivestart' => 'number', 'adaptiveend' => 'number', 'maximumstates' => 'number', 'maximumtableentries' => 'number', 'maximumfrags' => 'number',
			'syncookies' => 'enum', 'syncookies_start' => 'number', 'syncookies_end' => 'number', 'aliasesresolveinterval' => 'number', 'checkaliasesurlcert' => 'flag',
			'disablereplyto' => 'flag', 'bypassstaticroutes' => 'flag', 'no_apipa_block' => 'flag', 'bogonsinterval' => 'enum',
			'disable_auto_floating_states' => 'flag', 'disablevpnrules' => 'flag', 'disablenegate' => 'flag',
				'disablefilter' => 'flag', 'confirm_disablefilter' => 'flag'];
		foreach (StateTimeout::cases() as $timeout) {
			$fields[$timeout->element()] = 'number';
		}
		return $fields;
	}

	/** The options the policy compiles with: as saved, and with the table entry limit 1.2 raised for the IPv6 bogon table. */
	public static function compiled(DOMDocument $doc): PfOptions {
		$options = self::options($doc);
		if (BogonTables::devices($doc) === [] || Ipv6Blocking::fromDocument($doc) !== null
			|| ($options->maximumTableEntries ?? 0) >= BogonTables::TABLE_ENTRIES) {
			return $options;
		}
		return new PfOptions($options->optimization, $options->scrub, $options->syncookies, $options->adaptive, $options->maximumStates,
			BogonTables::TABLE_ENTRIES, $options->maximumFragments, $options->timeouts, $options->filterDisabled, $options->statePolicy,
			$options->reflection, $options->replyToDisabled, $options->hostId, $options->vpnScrub, $options->interfaceScrub);
	}

	/** The saved options as the compiler uses them. A malformed stored value is treated as not set. */
	public static function options(DOMDocument $doc): PfOptions {
		$system = self::system($doc);
		$number = static fn(string $name, int $min, int $max): ?int => self::stored($system, $name, $min, $max);
		$start = $number('adaptivestart', 0, PfOptions::MAX_LIMIT);
		$end = $number('adaptiveend', 0, PfOptions::MAX_LIMIT);
		$mode = $system === null ? null : XmlFields::optionalText($system, 'syncookies');
		$mode = in_array($mode, ['adaptive', 'always'], true) ? $mode : 'never';
		$cookieStart = $mode === 'adaptive' ? $number('syncookies_start', 1, 100) : null;
		$cookieEnd = $mode === 'adaptive' ? $number('syncookies_end', 1, 100) : null;
		if ($mode === 'adaptive' && ($cookieStart ?? SynCookies::DEFAULT_START) <= ($cookieEnd ?? SynCookies::DEFAULT_END)) {
			// An inconsistent saved pair would never have loaded on the pinned system either: fall back to the defaults.
			[$cookieStart, $cookieEnd] = [null, null];
		}
		$timeouts = [];
		foreach (StateTimeout::cases() as $timeout) {
			$seconds = $number($timeout->element(), 1, StateTimeout::MAX_SECONDS);
			if ($seconds !== null) {
				$timeouts[$timeout->value] = $seconds;
			}
		}
		return new PfOptions(Optimization::fromStored($system === null ? null : XmlFields::optionalText($system, 'optimization')),
			new ScrubOptions(self::present($system, 'scrubnodf'), self::present($system, 'scrubrnid'), self::present($system, 'disablescrub')),
			new SynCookies($mode, $cookieStart, $cookieEnd), $start !== null && $end !== null && $start <= $end ? new AdaptiveTimeouts($start, $end) : null,
			$number('maximumstates', 1, PfOptions::MAX_LIMIT), $number('maximumtableentries', 1, PfOptions::MAX_LIMIT),
			$number('maximumfrags', 1, PfOptions::MAX_LIMIT), $timeouts, self::present($system, 'disablefilter'),
			StatePolicy::fromStored($system === null ? null : XmlFields::optionalText($system, 'statepolicy')),
			self::reflection($system), self::present($system, 'disablereplyto'),
			self::hostId($doc), self::vpnScrub($doc, $system), self::interfaceScrub($doc));
	}

	/**
	 * `disablenatreflection` and `enablenatreflectionpurenat` as pinned. NAT + Proxy was the pinned default of absent elements;
	 * 2.0 stays off until `enablenatreflectionproxy` chooses it, which the importer sets for a 1.2 configuration that used it.
	 */
	private static function reflection(?DOMElement $system): NatReflection {
		$off = self::present($system, 'disablenatreflection');
		$pure = !$off && self::present($system, 'enablenatreflectionpurenat');
		return new NatReflection($pure, self::present($system, 'enablebinatreflection'), self::present($system, 'enablenatreflectionhelper'),
			!$off && !$pure && self::present($system, 'enablenatreflectionproxy'),
			self::stored($system, 'reflectiontimeout', 1, 86400) ?? NatReflection::DEFAULT_TIMEOUT);
	}

	/** The pfsync host identifier saved by System > High Availability; a malformed value is ignored, as the pinned filter ignored it. */
	private static function hostId(DOMDocument $doc): ?string {
		$section = XmlFields::child($doc->documentElement, 'hasync');
		$text = strtolower(trim(($section === null ? null : XmlFields::optionalText($section, 'pfhostid')) ?? ''));
		return $text !== '' && PfOptions::validHostId($text) ? $text : null;
	}

	/** The enabled interfaces with an MSS value (Interfaces > [name] > Link Settings); a value out of range is ignored. */
	private static function interfaceScrub(DOMDocument $doc): ?InterfaceScrub {
		$path = new \DOMXPath($doc);
		$clamps = [];
		foreach ($path->query('/freesense/interfaces/*[enable and mss and not(disabled)]') as $element) {
			$device = trim((string)$path->evaluate('string(device)', $element)) ?: trim((string)$path->evaluate('string(if)', $element));
			$mss = trim((string)$path->evaluate('string(mss)', $element));
			if (InterfaceBinding::validDevice($device) && ctype_digit($mss) && (int)$mss >= 576 && (int)$mss <= 65535) {
				$clamps[$device] = (int)$mss;
			}
		}
		return $clamps === [] ? null : new InterfaceScrub($clamps);
	}

	/** The enabled assignments whose device is a tunnel (see VpnScrub), in configuration order. */
	public static function tunnelDevices(DOMDocument $doc): array {
		$devices = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $binding) {
			if (preg_match(VpnScrub::DEVICE_PATTERN, $binding->device) === 1 && !in_array($binding->device, $devices, true)) {
				$devices[] = $binding->device;
			}
		}
		return array_slice($devices, 0, VpnScrub::MAX_DEVICES);
	}

	/** VPN packet processing for the assigned tunnels; an enabled clamp without a valid value uses 1400, as on the pinned system. */
	private static function vpnScrub(DOMDocument $doc, ?DOMElement $system): ?VpnScrub {
		$noDf = self::present($system, 'vpn_scrubnodf');
		$reassemble = self::present($system, 'vpn_fragment_reassemble');
		$mss = self::present($system, 'maxmss_enable') ? (self::stored($system, 'maxmss', self::MSS_MIN, self::MSS_MAX) ?? self::MSS_DEFAULT) : null;
		if ($mss === null && !$noDf && !$reassemble) {
			return null;
		}
		return VpnScrub::forDevices(self::tunnelDevices($doc), $mss, $noDf, $reassemble);
	}

	/** The form values (numbers as text, an empty text for "default") including the revision of exactly these values. */
	public static function draft(DOMDocument $doc): array {
		$options = self::options($doc);
		$system = self::system($doc);
		$values = ['scrubnodf' => $options->scrub->noDontFragment, 'scrubrnid' => $options->scrub->randomId, 'disablescrub' => $options->scrub->disabled,
			'optimization' => $options->optimization->value, 'adaptivestart' => self::text($options->adaptive?->start), 'adaptiveend' => self::text($options->adaptive?->end),
			'maximumstates' => self::text($options->maximumStates), 'maximumtableentries' => self::text($options->maximumTableEntries),
			'maximumfrags' => self::text($options->maximumFragments), 'syncookies' => $options->syncookies->mode,
			'syncookies_start' => self::text($options->syncookies->start), 'syncookies_end' => self::text($options->syncookies->end),
			'disablefilter' => $options->filterDisabled, 'confirm_disablefilter' => false,
			'statepolicy' => $options->statePolicy->value, 'disablereplyto' => $options->replyToDisabled, 'maxmss_enable' => self::present($system, 'maxmss_enable'),
			'vpn_scrubnodf' => self::present($system, 'vpn_scrubnodf'), 'vpn_fragment_reassemble' => self::present($system, 'vpn_fragment_reassemble'),
			'maxmss' => self::text(self::stored($system, 'maxmss', self::MSS_MIN, self::MSS_MAX)),
			'natreflection' => $options->reflection->mode(),
			'reflectiontimeout' => self::text(self::stored($system, 'reflectiontimeout', 1, 86400)), 'enablebinatreflection' => $options->reflection->oneToOne,
			'enablenatreflectionhelper' => $options->reflection->helper,
			'allow_nat64_prefix_override' => self::present($system, 'allow_nat64_prefix_override'),
			// 1.2 "Static route filtering" (/filter/bypassstaticroutes) and "Disable blocking of IPv4 link-local" (Firewall\Automatic\HostDefaults).
			'bypassstaticroutes' => (new \DOMXPath($doc))->query('/*/filter/bypassstaticroutes')->length > 0,
			'no_apipa_block' => self::present($system, 'no_apipa_block'), 'bogonsinterval' => BogonTables::interval($doc),
			// The automatic VPN rules and state policy of IPsec (IpsecPolicy, VpnNetworks).
			'disable_auto_floating_states' => self::present($system, 'disable_auto_floating_states'),
			'disablevpnrules' => self::present($system, 'disablevpnrules'), 'disablenegate' => self::present($system, 'disablenegate')];
		foreach (StateTimeout::cases() as $timeout) {
			$values[$timeout->element()] = self::text($options->timeouts[$timeout->value] ?? null);
		}
		$interval = AliasResolutionInterval::snapshot($doc)['seconds'];
		$values['aliasesresolveinterval'] = $interval === AliasResolutionInterval::DEFAULT_SECONDS ? '' : (string)$interval;
		$values['checkaliasesurlcert'] = $system === null || !self::present($system, 'allowinsecurealiasesurl');
		$saved = $values;
		unset($saved['confirm_disablefilter']);
		return ['revision' => hash('sha256', "freesense-pf-options-v1\n" . json_encode($saved, JSON_THROW_ON_ERROR))] + $values;
	}

	/**
	 * Validate the submitted values against the current document and write the changed elements.
	 * @param array<string,mixed> $values every field of fields() with its decoded type
	 * @throws DomainException when the page was stale
	 * @throws InvalidField on the first invalid field, before anything is written
	 */
	public static function save(DOMDocument $doc, array $values): array {
		$current = self::draft($doc);
		if (!hash_equals($current['revision'], $values['revision'])) {
			throw new DomainException('The firewall options changed. Refresh before saving.');
		}
		$submitted = array_diff_key($values, ['revision' => 0, 'confirm_disablefilter' => 0]);
		$saved = array_diff_key($current, ['revision' => 0, 'confirm_disablefilter' => 0]);
		ksort($submitted);
		ksort($saved);
		if ($submitted === $saved) {
			return $current;
		}
		$wanted = self::parse($values);
		if ($wanted->filterDisabled && !$current['disablefilter']) {
			if ($values['confirm_disablefilter'] !== true) {
				throw new InvalidField('confirm_disablefilter', 'Confirm that you understand that all packet filtering and NAT stop while the firewall is disabled.');
			}
			if (self::permit($doc) === null) {
				throw new InvalidField('disablefilter', 'The firewall cannot be disabled while no confirmed management permit exists. Confirm the management access first.');
			}
		}
		$seconds = $values['aliasesresolveinterval'] === '' ? AliasResolutionInterval::DEFAULT_SECONDS : (int)$values['aliasesresolveinterval'];
		if ($seconds < 1 || $seconds > AliasResolutionInterval::MAX_SECONDS) {
			throw new InvalidField('aliasesresolveinterval', 'Choose an interval between 1 and ' . AliasResolutionInterval::MAX_SECONDS . ' seconds, or leave it empty for 300.');
		}
		$before = self::options($doc);
		$system = self::system($doc) ?? $doc->documentElement->appendChild($doc->createElement('system'));
		foreach (self::FLAGS as $name => $text) {
			self::setFlag($doc, $system, $name, $text, $values[$name]);
		}
		self::setText($doc, $system, 'optimization', $wanted->optimization === $before->optimization ? null : [$wanted->optimization->value],
			$wanted->optimization === Optimization::Normal);
		$cookies = $wanted->syncookies;
		self::setText($doc, $system, 'syncookies', $cookies->mode === $before->syncookies->mode ? null : [$cookies->mode], $cookies->isDefault());
		$numbers = ['adaptivestart' => $wanted->adaptive?->start, 'adaptiveend' => $wanted->adaptive?->end, 'maximumstates' => $wanted->maximumStates,
			'maximumtableentries' => $wanted->maximumTableEntries, 'maximumfrags' => $wanted->maximumFragments,
			'syncookies_start' => $cookies->start, 'syncookies_end' => $cookies->end];
		$was = ['adaptivestart' => $before->adaptive?->start, 'adaptiveend' => $before->adaptive?->end, 'maximumstates' => $before->maximumStates,
			'maximumtableentries' => $before->maximumTableEntries, 'maximumfrags' => $before->maximumFragments,
			'syncookies_start' => $before->syncookies->start, 'syncookies_end' => $before->syncookies->end];
		foreach (StateTimeout::cases() as $timeout) {
			$numbers[$timeout->element()] = $wanted->timeouts[$timeout->value] ?? null;
			$was[$timeout->element()] = $before->timeouts[$timeout->value] ?? null;
		}
		foreach ($numbers as $name => $number) {
			self::setText($doc, $system, $name, $number === $was[$name] ? null : [(string)$number], $number === null);
		}
		self::setText($doc, $system, 'statepolicy', $wanted->statePolicy === $before->statePolicy ? null : [$wanted->statePolicy->value], $wanted->statePolicy === StatePolicy::IfBound);
		$mode = $wanted->reflection->mode();
		if ($mode !== $before->reflection->mode()) {
			self::setFlagElement($doc, $system, 'disablenatreflection', $mode === 'disable');
			self::setFlagElement($doc, $system, 'enablenatreflectionpurenat', $mode === 'purenat');
			self::setFlagElement($doc, $system, 'enablenatreflectionproxy', $mode === 'proxy');
		}
		$timeout = $values['reflectiontimeout'] === '' ? null : (int)$values['reflectiontimeout'];
		$timeoutBefore = self::stored($system, 'reflectiontimeout', 1, 86400);
		self::setText($doc, $system, 'reflectiontimeout', $timeout === $timeoutBefore ? null : [(string)$timeout], $timeout === null);
		$mss = $values['maxmss_enable'] && $values['maxmss'] !== '' ? (int)$values['maxmss'] : null;
		$mssBefore = self::stored($system, 'maxmss', self::MSS_MIN, self::MSS_MAX);
		self::setText($doc, $system, 'maxmss', $mss === $mssBefore ? null : [(string)$mss], $mss === null);
		self::setUrlCheck($doc, $system, $values['checkaliasesurlcert']);
		if ($values['bogonsinterval'] !== $current['bogonsinterval']) {
			if (!isset(BogonTables::INTERVALS[$values['bogonsinterval']])) {
				throw new InvalidField('bogonsinterval', 'Choose monthly, weekly or daily.');
			}
			$bogons = (new \DOMXPath($doc))->query('bogons', $system)->item(0) ?? $system->appendChild($doc->createElement('bogons'));
			(new \DOMXPath($doc))->query('interval', $bogons)->item(0)?->remove();
			$bogons->appendChild($doc->createElement('interval', $values['bogonsinterval']));
		}
		if ($values['bypassstaticroutes'] !== $current['bypassstaticroutes']) {
			$filter = (new \DOMXPath($doc))->query('/*/filter')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('filter'));
			self::setFlagElement($doc, $filter, 'bypassstaticroutes', $values['bypassstaticroutes']);
		}
		AliasResolutionInterval::save($doc, AliasResolutionInterval::snapshot($doc)['revision'], $seconds);
		return self::draft($doc);
	}

	/** Build and validate the option set a form submits. Syncookie percentages only count in adaptive mode, as before. */
	public static function parse(array $values): PfOptions {
		$number = static function (string $name, int $min, int $max) use ($values): ?int {
			$text = $values[$name];
			if ($text === '') {
				return null;
			}
			$value = (int)$text;
			if ($value < $min || $value > $max) {
				throw new InvalidField($name, 'Enter a whole number from ' . $min . ' to ' . $max . ', or leave it empty for the default.');
			}
			return $value;
		};
		$start = $number('adaptivestart', 0, PfOptions::MAX_LIMIT);
		$end = $number('adaptiveend', 0, PfOptions::MAX_LIMIT);
		if (($start === null) !== ($end === null)) {
			throw new InvalidField($start === null ? 'adaptivestart' : 'adaptiveend', 'The adaptive timeout values must be set together.');
		}
		$mode = $values['syncookies'];
		$timeouts = [];
		foreach (StateTimeout::cases() as $timeout) {
			$seconds = $number($timeout->element(), 1, StateTimeout::MAX_SECONDS);
			if ($seconds !== null) {
				$timeouts[$timeout->value] = $seconds;
			}
		}
		$statePolicy = StatePolicy::tryFrom($values['statepolicy']) ?? throw new InvalidField('statepolicy', 'Choose one of the listed state policies.');
		if (!in_array($values['natreflection'], self::REFLECTION_MODES, true)) {
			throw new InvalidField('natreflection', 'Choose Disabled, NAT + Proxy or Pure NAT.');
		}
		if ($values['maxmss'] !== '' && !TextFormat::MssOrEmpty->accepts($values['maxmss'])) {
			throw new InvalidField('maxmss', 'Enter a whole number from ' . self::MSS_MIN . ' to ' . self::MSS_MAX . ', or leave it empty for ' . self::MSS_DEFAULT . '.');
		}
		$optimization = Optimization::tryFrom($values['optimization']) ?? throw new InvalidField('optimization', 'Choose one of the listed optimization types.');
		return new PfOptions($optimization, new ScrubOptions($values['scrubnodf'], $values['scrubrnid'], $values['disablescrub']),
			new SynCookies($mode, $mode === 'adaptive' ? $number('syncookies_start', 1, 100) : null, $mode === 'adaptive' ? $number('syncookies_end', 1, 100) : null),
			$start === null ? null : new AdaptiveTimeouts($start, $end), $number('maximumstates', 1, PfOptions::MAX_LIMIT),
			$number('maximumtableentries', 1, PfOptions::MAX_LIMIT), $number('maximumfrags', 1, PfOptions::MAX_LIMIT), $timeouts, $values['disablefilter'],
			$statePolicy, new NatReflection($values['natreflection'] === 'purenat', $values['enablebinatreflection'], $values['enablenatreflectionhelper'],
				$values['natreflection'] === 'proxy', $number('reflectiontimeout', 1, 86400) ?? NatReflection::DEFAULT_TIMEOUT), $values['disablereplyto']);
	}

	private static function permit(DOMDocument $doc): ?ManagementPermit {
		try {
			return ManagementPermit::fromDocument($doc);
		} catch (DomainException|InvalidArgumentException) {
			return null;
		}
	}

	private static function system(DOMDocument $doc): ?DOMElement {
		return XmlFields::child($doc->documentElement, 'system');
	}

	private static function present(?DOMElement $system, string $name): bool {
		return $system !== null && XmlFields::child($system, $name) !== null;
	}

	private static function stored(?DOMElement $system, string $name, int $min, int $max): ?int {
		$text = $system === null ? null : XmlFields::optionalText($system, $name);
		if ($text === null || preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', trim($text)) !== 1) {
			return null;
		}
		$value = (int)trim($text);
		return $value >= $min && $value <= $max ? $value : null;
	}

	private static function text(?int $value): string {
		return $value === null ? '' : (string)$value;
	}

	/** Add or remove a marker element with the pinned text "yes". */
	private static function setFlagElement(DOMDocument $doc, DOMElement $system, string $name, bool $on): void {
		self::setFlag($doc, $system, $name, 'yes', $on);
	}

	private static function setFlag(DOMDocument $doc, DOMElement $system, string $name, string $text, bool $on): void {
		$element = XmlFields::child($system, $name);
		if ($on === ($element !== null)) {
			return;
		}
		if ($on) {
			$system->appendChild($doc->createElement($name, $text));
		} else {
			$system->removeChild($element);
		}
	}

	/** @param list<string>|null $replace the new text when the value changed, null to leave the element alone */
	private static function setText(DOMDocument $doc, DOMElement $system, string $name, ?array $replace, bool $remove): void {
		if ($replace === null) {
			return;
		}
		$element = XmlFields::child($system, $name);
		if ($remove) {
			if ($element !== null) {
				$system->removeChild($element);
			}
			return;
		}
		if ($element === null) {
			$element = $system->appendChild($doc->createElement($name));
		}
		$element->textContent = $replace[0];
	}

	private static function setUrlCheck(DOMDocument $doc, DOMElement $system, bool $verify): void {
		$insecure = XmlFields::child($system, 'allowinsecurealiasesurl');
		if ($verify === ($insecure === null)) {
			return;
		}
		if ($verify) {
			$system->removeChild($insecure);
			return;
		}
		$system->appendChild($doc->createElement('allowinsecurealiasesurl', '1'));
		$check = XmlFields::child($system, 'checkaliasesurlcert');
		if ($check !== null) {
			$system->removeChild($check);
		}
	}
}
