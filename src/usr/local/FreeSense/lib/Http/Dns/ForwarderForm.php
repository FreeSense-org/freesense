<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\Forwarder\ForwarderOverrides;
use FreeSense\Dns\Forwarder\ForwarderRuntime;
use FreeSense\Dns\Forwarder\ForwarderService;
use FreeSense\Dns\Forwarder\ForwarderSettings;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Services > DNS Forwarder: General Settings, Host Overrides, Domain Overrides and Apply Changes. As 1.2, saving and
 * deleting only stage the change; Apply Changes restarts or stops dnsmasq.
 */
enum ForwarderForm: string implements SystemCommand {
	case Settings = 'saveForwarderSettings';
	case Host = 'saveForwarderHost';
	case RemoveHost = 'removeForwarderHost';
	case Domain = 'saveForwarderDomain';
	case RemoveDomain = 'removeForwarderDomain';
	case Apply = 'applyDnsForwarder';

	public const string PAGE = '/services/dns-forwarder';
	public const string HOSTS_PAGE = '/services/dns-forwarder/host-overrides';
	public const string DOMAINS_PAGE = '/services/dns-forwarder/domain-overrides';

	public function path(): string {
		return '/api/v1' . match ($this) {
			self::Settings => self::PAGE,
			self::Host => self::HOSTS_PAGE, self::RemoveHost => self::HOSTS_PAGE . '/remove',
			self::Domain => self::DOMAINS_PAGE, self::RemoveDomain => self::DOMAINS_PAGE . '/remove',
			self::Apply => self::PAGE . '/apply',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::Host => ApiPermission::EditForwarderHost,
			self::Domain => ApiPermission::EditForwarderDomain,
			default => ApiPermission::EditDnsForwarder,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $bytes = 253): array => ['type' => 'string', 'required' => true, 'label' => $label,
			'minBytes' => 0, 'maxBytes' => $bytes];
		$revision = ['type' => 'revision', 'required' => true];
		$index = static fn(bool $required): array => ['type' => 'integer', 'required' => $required, 'label' => 'Override', 'min' => 0, 'max' => 511];
		$labels = [];
		$fields = [];
		switch ($this) {
			case self::Settings:
				$choices = [];
				if ($document !== null) {
					try {
						$choices = ForwarderSettings::interfaceChoices($document);
						foreach (ForwarderSettings::fromDocument($document)->interfaces as $saved) $choices[$saved] ??= "$saved (unavailable)";
					} catch (InvalidArgumentException) {
						$choices = [];
					}
				}
				$item = $choices === [] ? ['type' => 'string', 'maxBytes' => 64] : ['type' => 'enum', 'choices' => array_map('strval', array_keys($choices))];
				$fields = [
					'revision' => $revision,
					'enable' => $flag('Enable DNS forwarder'),
					'regdhcpstatic' => $flag('Register DHCP static mappings in DNS forwarder'),
					'dhcpfirst' => $flag('Resolve DHCP mappings first'),
					'no_system_dns' => $flag('Do not use system DNS servers'),
					'strict_order' => $flag('Query DNS servers sequentially'),
					'domain_needed' => $flag('Require domain'),
					'no_private_reverse' => $flag('Do not forward private reverse lookups'),
					'port' => $text('Listen Port', 5),
					'interface' => ['type' => 'list', 'required' => true, 'label' => 'Interfaces', 'items' => $item, 'unique' => true,
						'minItems' => 0, 'maxItems' => $choices === [] ? 256 : count($choices)],
					'strictbind' => $flag('Strict interface binding'),
					'custom_options' => $text('Custom options', ForwarderSettings::MAX_CUSTOM_BYTES),
				];
				if ($choices !== []) $labels['interface'] = $choices;
				break;
			case self::Host:
				$fields = ['revision' => $revision, 'index' => $index(false), 'host' => $text('Host'), 'domain' => $text('Domain'),
					'ip' => $text('IP Address', 45), 'descr' => $text('Description', 255),
					'aliases' => ['type' => 'list', 'required' => true, 'label' => 'Additional Names for this Host', 'minItems' => 0,
						'maxItems' => ForwarderOverrides::MAX_ALIASES, 'items' => ['type' => 'record', 'fields' => [
							'host' => $text('Host name', 63), 'domain' => $text('Domain'), 'description' => $text('Description', 255)]]]];
				break;
			case self::Domain:
				$fields = ['revision' => $revision, 'index' => $index(false), 'domain' => $text('Domain'), 'ip' => $text('IP Address', 51),
					'source' => $text('Source IP', 45), 'descr' => $text('Description', 255)];
				break;
			case self::Apply:
				$fields = ['action' => ['type' => 'enum', 'required' => true, 'choices' => ['status', 'apply'], 'label' => 'Action'],
					'sha' => ['type' => 'string', 'required' => false, 'maxBytes' => 64, 'label' => 'Reviewed settings']];
				break;
			default:
				$fields = ['revision' => $revision, 'index' => $index(true)];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($labels !== []) $schema['choiceLabels'] = $labels;
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?ForwarderRuntime $runtime = null): array {
		$runtime ??= new ForwarderRuntime();
		if ($this === self::Apply) return $this->apply($store, $values, $authorize, $runtime);
		try {
			return $store->editDocument(function (DOMDocument $document) use ($values, $authorize, $runtime): array {
				$identity = $authorize($document);
				switch ($this) {
					case self::Settings:
						$mayCustom = $identity?->allows(ApiPermission::EditForwarderCustom) ?? false;
						ForwarderSettings::save($document, $values['revision'], $values, $mayCustom,
							fn(array $options): bool => $runtime->service()->accepts($options));
						break;
					case self::Host:
						ForwarderOverrides::saveHost($document, $values['revision'], $values['index'] ?? null, $values);
						break;
					case self::Domain:
						ForwarderOverrides::saveDomain($document, $values['revision'], $values['index'] ?? null, $values);
						break;
					case self::RemoveHost:
						ForwarderOverrides::removeHost($document, $values['revision'], $values['index']);
						break;
					default:
						ForwarderOverrides::removeDomain($document, $values['revision'], $values['index']);
				}
				return ['revision' => ForwarderSettings::revision($document), 'message' => 'Saved. Apply the changes to use them.'];
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema($store->document())['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage());
		}
	}

	private function apply(ConfigurationStore $store, array $values, callable $authorize, ForwarderRuntime $runtime): array {
		try {
			return $store->withLockedDocument(static function (DOMDocument $document) use ($values, $authorize, $runtime): array {
				$authorize($document);
				if ($values['action'] === 'status') {
					return ['changed' => $runtime->service()->pending($document), 'error' => null, 'sha' => ''];
				}
				return $runtime->apply($document);
			});
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidArgumentException $error) {
			throw new FormError(409, 'apply_refused', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'apply_failed', $error->getMessage());
		} catch (Throwable) {
			throw new FormError(503, 'apply_failed', 'The changes could not be applied.');
		}
	}
}
