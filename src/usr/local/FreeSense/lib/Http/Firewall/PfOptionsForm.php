<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\PfOptions\Optimization;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Firewall\PfOptions\StatePolicy;
use FreeSense\Firewall\PfOptions\StateTimeout;
use FreeSense\Firewall\PfOptions\SynCookies;
use FreeSense\Validation\InvalidField;

/**
 * System > Advanced > Firewall & NAT. Save changes the configured policy only: the new options reach the packet filter
 * through the reviewed policy activation of the Firewall pages, never from this page.
 */
enum PfOptionsForm: string implements SystemCommand {
	case Save = 'saveFirewallOptions';

	public const string PAGE = '/system/advanced/firewall';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAdvancedFirewall;
	}

	public function schema(?DOMDocument $document = null): array {
		$labels = ['scrubnodf' => 'Clear invalid DF bits instead of dropping the packets', 'scrubrnid' => 'Insert a stronger ID into IP header of packets passing through the filter',
			'disablescrub' => 'Disable Firewall Scrub', 'optimization' => 'Firewall Optimization Options', 'adaptivestart' => 'Adaptive start', 'adaptiveend' => 'Adaptive end',
			'maximumstates' => 'Firewall Maximum States', 'maximumtableentries' => 'Firewall Maximum Table Entries', 'maximumfrags' => 'Firewall Maximum Fragment Entries',
			'syncookies' => 'SYN cookies', 'syncookies_start' => 'SYN cookies start (% of states)', 'syncookies_end' => 'SYN cookies end (% of states)',
			'disablefilter' => 'Disable all packet filtering', 'confirm_disablefilter' => 'I understand that all packet filtering and NAT stop while the firewall is disabled',
			'statepolicy' => 'Firewall State Policy', 'disablereplyto' => 'Disable reply-to on WAN rules',
			'bypassstaticroutes' => 'Bypass firewall rules for traffic on the same interface',
				'no_apipa_block' => 'Disable blocking of IPv4 link-local', 'bogonsinterval' => 'Update Frequency',
				'disable_auto_floating_states' => 'Disable state-policy override for IPsec rules',
				'disablevpnrules' => 'Disable Auto-added VPN rules', 'disablenegate' => 'Disable Negate rules',
				'maxmss_enable' => 'Enable MSS clamping on VPN traffic',
			'maxmss' => 'Maximum MSS', 'vpn_scrubnodf' => 'Clear invalid DF bits on VPN traffic',
				'vpn_fragment_reassemble' => 'Reassemble IP fragments on VPN traffic', 'natreflection' => 'NAT Reflection mode for port forwards',
				'reflectiontimeout' => 'Reflection Timeout', 'allow_nat64_prefix_override' => 'NAT64 Prefix Override', 'enablebinatreflection' => 'Enable NAT Reflection for 1:1 NAT',
			'enablenatreflectionhelper' => 'Enable automatic outbound NAT for Reflection',
				'aliasesresolveinterval' => 'Aliases Hostnames Resolve Interval',
				'checkaliasesurlcert' => 'Verify HTTPS certificates when downloading alias URLs'];
		foreach (StateTimeout::cases() as $timeout) {
			$labels[$timeout->element()] = $timeout->label();
		}
		$fields = [];
		foreach (PfOptionsConfig::fields() as $name => $kind) {
			$fields[$name] = match ($kind) {
				'revision' => ['type' => 'revision', 'required' => true],
				'flag' => ['type' => 'boolean', 'required' => true, 'label' => $labels[$name]],
				'enum' => ['type' => 'enum', 'required' => true, 'label' => $labels[$name],
					'choices' => match ($name) {
						'optimization' => array_column(Optimization::cases(), 'value'),
						'statepolicy' => array_column(StatePolicy::cases(), 'value'),
						'natreflection' => PfOptionsConfig::REFLECTION_MODES,
						'bogonsinterval' => array_keys(\FreeSense\Firewall\Automatic\BogonTables::INTERVALS),
						default => SynCookies::MODES,
					}],
				'mss' => ['type' => 'string', 'required' => true, 'label' => $labels[$name], 'minBytes' => 0, 'maxBytes' => 5, 'format' => 'mssOrEmpty'],
				'number' => ['type' => 'string', 'required' => true, 'label' => $labels[$name], 'minBytes' => 0, 'maxBytes' => 10, 'format' => 'digitsOrEmpty'],
			};
		}
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => $fields];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				return PfOptionsConfig::save($doc, $values);
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}
}
