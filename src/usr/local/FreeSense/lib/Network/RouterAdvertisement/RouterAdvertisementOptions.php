<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\RouterAdvertisement;

use FreeSense\Network\IpLiteral;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Dhcp\Dhcp6Fields;
use FreeSense\Dhcp\XmlEdit;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * The pinned Services > Router Advertisements options of one interface (services_dhcp.inc radvd_form()/radvd_save()), stored in
 * /freesense/dhcpdv6/<role> with the 1.2 names: ramode, rapriority, ravalidlifetime, rapreferredlifetime, raminrtradvinterval,
 * ramaxrtradvinterval, raadvdefaultlifetime, pref64 (enable, prefix, lifetime), radomainsearchlist, radnsserver[], radvd-dns,
 * rasamednsasdhcp6, subnets/item[]. Empty numbers mean the pinned defaults.
 */
final readonly class RouterAdvertisementOptions {
	public const string NAT64_WELLKNOWN = '64:ff9b::/96';
	public const int MAX_SUBNETS = 32;

	public function __construct(public ?int $validLifetime = null, public ?int $preferredLifetime = null, public ?int $minInterval = null,
		public ?int $maxInterval = null, public ?int $routerLifetime = null, public bool $pref64 = false, public string $pref64Prefix = '',
		public ?int $pref64Lifetime = null, public string $domainSearchList = '', public bool $dnsEnabled = true, public bool $mirrorDhcp6 = false,
		public array $subnets = []) {}

	private static function record(DOMDocument $doc, string $role): ?DOMElement {
		$node = (new DOMXPath($doc))->query("/freesense/dhcpdv6/$role")->item(0);
		return $node instanceof DOMElement ? $node : null;
	}

	private static function number(?string $value): ?int {
		return $value !== null && preg_match('/\A[0-9]{1,9}\z/', $value) ? (int)$value : null;
	}

	/** @return array{mode:?string,priority:?string,dns:list<string>,options:self} the stored 1.2 values (mode/priority null when absent) */
	public static function read(DOMDocument $doc, string $role = 'lan'): array {
		$record = self::record($doc, $role);
		if ($record === null) {
			return ['mode' => null, 'priority' => null, 'dns' => [], 'options' => new self()];
		}
		$text = static fn(string $name): ?string => Dhcp6Fields::scalar($record, $name);
		$pref64 = (new XmlEdit($record))->children('pref64')[0] ?? null;
		$subnets = [];
		foreach ((new DOMXPath($doc))->query('subnets/item', $record) as $item) {
			$subnets[] = trim($item->textContent);
		}
		$options = new self(self::number($text('ravalidlifetime')), self::number($text('rapreferredlifetime')), self::number($text('raminrtradvinterval')),
			self::number($text('ramaxrtradvinterval')), self::number($text('raadvdefaultlifetime')),
			$pref64 !== null && Dhcp6Fields::scalar($pref64, 'enable') !== null, $pref64 === null ? '' : (Dhcp6Fields::scalar($pref64, 'prefix') ?? ''),
			$pref64 === null ? null : self::number(Dhcp6Fields::scalar($pref64, 'lifetime')), $text('radomainsearchlist') ?? '',
			$text('radvd-dns') !== 'disabled', $text('rasamednsasdhcp6') !== null, $subnets);
		$priority = $text('rapriority');
		return ['mode' => $text('ramode'), 'priority' => $priority === 'medium' ? 'normal' : $priority,
			'dns' => Dhcp6Fields::repeated($record, 'radnsserver'), 'options' => $options];
	}

	/** Pinned radvd_save() validation, field by field. */
	/** @param ?DOMDocument $doc the configuration whose firewall aliases may be named as RA subnets (pinned is_alias()) */
	public static function fromFields(array $values, ?DOMDocument $doc = null): self {
		$int = static function (string $name) use ($values): ?int {
			$value = $values[$name] ?? '';
			if ($value === '' || $value === null) {
				return null;
			}
			if (!is_string($value) || !preg_match('/\A[0-9]{1,9}\z/', $value)) {
				throw new InvalidField($name, 'Enter a whole number.');
			}
			return (int)$value;
		};
		[$valid, $preferred, $min, $max, $router, $nat64] = [$int('validLifetime'), $int('preferredLifetime'), $int('minInterval'),
			$int('maxInterval'), $int('routerLifetime'), $int('pref64Lifetime')];
		if ($valid !== null && $valid < 7200) {
			throw new InvalidField('validLifetime', 'A valid lifetime below 2 hours will be ignored by clients (RFC 4862 Section 5.5.3 point e).');
		}
		if ($min !== null && $min < 3) {
			throw new InvalidField('minInterval', 'Minimum advertisement interval must be no less than 3.');
		}
		if ($min !== null && $max !== null && $min > 0.75 * $max) {
			throw new InvalidField('minInterval', 'Minimum advertisement interval must be no greater than 0.75 * Maximum advertisement interval.');
		}
		if ($max !== null && ($max < 4 || $max > 1800)) {
			throw new InvalidField('maxInterval', 'Maximum advertisement interval must be no less than 4 and no greater than 1800.');
		}
		if ($router !== null && ($router < 1 || $router > 9000)) {
			throw new InvalidField('routerLifetime', 'Router lifetime must be an integer between 0 and 9000.');
		}
		if (($valid !== null && $preferred !== null && $valid < $preferred) || ($valid !== null && $preferred === null && $valid < 14400)
			|| ($valid === null && $preferred !== null && $preferred > 86400)) {
			throw new InvalidField('validLifetime', 'Default valid lifetime must be greater than Default preferred lifetime.');
		}
		$prefix = (string)($values['pref64Prefix'] ?? '');
		if ($prefix !== '') {
			$literal = IpLiteral::parse($prefix);
			if ($literal?->version() !== 6 || !$literal->isNetwork() || !in_array($literal->prefix, [32, 40, 48, 56, 64, 96], true)) {
				throw new InvalidField('pref64Prefix', 'The NAT64 prefix is invalid.');
			}
			$prefix = $literal->selector();
		}
		if ($nat64 !== null && ($nat64 < 1 || $nat64 > 65528)) {
			throw new InvalidField('pref64Lifetime', 'NAT64 Prefix Lifetime must be from 1 to 65528.');
		}
		$search = (string)($values['domainSearchList'] ?? '');
		foreach (Dhcp6Fields::searchList($search) as $domain) {
			if (!TextFormat::DnsDomain->accepts($domain)) {
				throw new InvalidField('domainSearchList', 'A valid domain search list must be specified.');
			}
		}
		$subnets = $values['subnets'] ?? [];
		if (!is_array($subnets) || !array_is_list($subnets) || count($subnets) > self::MAX_SUBNETS) {
			throw new InvalidField('subnets', 'Enter up to 32 RA subnets.');
		}
		$clean = [];
		foreach ($subnets as $subnet) {
			// Pinned radvd_save(): an alias name is stored as it is (services_radvd_configure() advertises only literal subnets).
			if (is_string($subnet) && $doc !== null && self::isAlias($doc, $subnet)) {
				$clean[] = $subnet;
				continue;
			}
			$literal = is_string($subnet) ? IpLiteral::parse(str_contains($subnet, '/') ? $subnet : "$subnet/128") : null;
			if ($literal?->version() !== 6) {
				throw new InvalidField('subnets', sprintf('An invalid subnet or alias was specified. [%s]', is_string($subnet) ? $subnet : '?'));
			}
			$clean[] = explode('/', $literal->selector())[0] . '/' . $literal->prefix;
		}
		return new self($valid, $preferred, $min, $max, $router, ($values['pref64'] ?? false) === true, $prefix, $nat64, $search,
			($values['dnsEnabled'] ?? true) === true, ($values['mirrorDhcp6'] ?? false) === true, array_values(array_unique($clean)));
	}

	public static function isAlias(DOMDocument $doc, string $name): bool {
		return preg_match('/\A[A-Za-z0-9_]{1,31}\z/', $name) === 1
			&& (new DOMXPath($doc))->query('/freesense/aliases/alias[name="' . $name . '"]')->length > 0;
	}

	/** The RA subnets that radvd advertises: the literal IPv6 subnets (an alias name is kept but not advertised, as pinned). */
	public function literalSubnets(): array {
		return array_values(array_filter($this->subnets, static fn(string $subnet): bool => str_contains($subnet, ':')));
	}

	/** Write the pinned fields in place (the DHCPv6 server fields of the same record stay untouched). */
	public function write(DOMDocument $doc, string $role, string $mode, string $priority, array $dns): void {
		$section = (new DOMXPath($doc))->query('/freesense/dhcpdv6')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('dhcpdv6'));
		$record = self::record($doc, $role) ?? $section->appendChild($doc->createElement($role));
		$edit = new XmlEdit($record);
		$number = static fn(?int $value): string => $value === null ? '' : (string)$value;
		$edit->text('ramode', $mode);
		$edit->text('rapriority', $priority === 'normal' ? 'medium' : $priority);
		$edit->text('ravalidlifetime', $number($this->validLifetime));
		$edit->text('rapreferredlifetime', $number($this->preferredLifetime));
		$edit->text('raminrtradvinterval', $number($this->minInterval));
		$edit->text('ramaxrtradvinterval', $number($this->maxInterval));
		$edit->text('raadvdefaultlifetime', $number($this->routerLifetime));
		$pref64 = ['enable' => $this->pref64 ? '' : null, 'prefix' => $this->pref64Prefix === '' ? null : $this->pref64Prefix,
			'lifetime' => $this->pref64Lifetime === null ? null : (string)$this->pref64Lifetime];
		$edit->nested('pref64', array_filter($pref64, static fn(?string $v): bool => $v !== null) === [] ? null : $pref64);
		$edit->text('radomainsearchlist', $this->domainSearchList);
		$edit->repeated('radnsserver', $dns);
		$edit->text('radvd-dns', $this->dnsEnabled ? 'enabled' : 'disabled');
		$edit->flag('rasamednsasdhcp6', $this->mirrorDhcp6);
		if ($this->subnets === []) {
			$edit->nested('subnets', null);
		} else {
			$edit->nested('subnets', []);
			$items = new XmlEdit((new XmlEdit($record))->children('subnets')[0]);
			$items->repeated('item', $this->subnets);
		}
	}

	public function fields(): array {
		$n = static fn(?int $value): string => $value === null ? '' : (string)$value;
		return ['validLifetime' => $n($this->validLifetime), 'preferredLifetime' => $n($this->preferredLifetime), 'minInterval' => $n($this->minInterval),
			'maxInterval' => $n($this->maxInterval), 'routerLifetime' => $n($this->routerLifetime), 'pref64' => $this->pref64,
			'pref64Prefix' => $this->pref64Prefix, 'pref64Lifetime' => $n($this->pref64Lifetime), 'domainSearchList' => $this->domainSearchList,
			'dnsEnabled' => $this->dnsEnabled, 'mirrorDhcp6' => $this->mirrorDhcp6, 'subnets' => $this->subnets];
	}
}
