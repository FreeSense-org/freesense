<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\IgmpProxy;

use Closure;
use DomainException;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ServiceActivation;
use FreeSense\Firewall\Activation\ServiceRules;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Igmpproxy\IgmpProxyEditor;
use FreeSense\System\Igmpproxy\IgmpProxyService;
use FreeSense\System\Igmpproxy\IgmpProxySettings;
use FreeSense\System\StepFailure;
use FreeSense\Validation\InvalidField;
use RuntimeException;
use Throwable;

/**
 * Services > IGMP Proxy (pinned services_igmpproxy.php and services_igmpproxy_edit.php): the general options, the entries and
 * Apply Changes. As in 1.2, saves are staged; Apply restarts the proxy and activates the firewall permits.
 */
enum IgmpProxyForm: string implements SystemCommand {
	case Settings = 'saveIgmpProxySettings';
	case Entry = 'saveIgmpProxyEntry';
	case Delete = 'deleteIgmpProxyEntry';
	case Apply = 'applyIgmpProxy';

	public const string PAGE = '/services/igmp-proxy';

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this) {
			self::Settings => '', self::Entry => '/entry', self::Delete => '/delete', self::Apply => '/apply',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::Settings, self::Apply => ApiPermission::EditIgmpProxy,
			self::Entry, self::Delete => ApiPermission::EditIgmpProxyEntry,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['revision' => ['type' => 'revision', 'required' => true]];
		$interfaces = $document === null ? ['lan' => 'LAN'] : IgmpProxyEditor::interfaceChoices($document);
		$labels = [];
		$fields = match ($this) {
			self::Settings => $revision + [
				'enable' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable IGMP'],
				'igmpxverbose' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable verbose logging'],
			],
			self::Entry => $revision + [
				'index' => ['type' => 'integer', 'required' => true, 'label' => 'Entry', 'min' => -1, 'max' => IgmpProxySettings::MAX_ENTRIES - 1],
				'ifname' => ['type' => 'enum', 'required' => true, 'label' => 'Interface', 'choices' => array_map('strval', array_keys($interfaces)) ?: ['']],
				'descr' => ['type' => 'string', 'required' => true, 'label' => 'Description', 'maxBytes' => 255],
				'type' => ['type' => 'enum', 'required' => true, 'label' => 'Type', 'choices' => array_keys(IgmpProxySettings::TYPES)],
				'threshold' => ['type' => 'string', 'required' => true, 'label' => 'Threshold', 'maxBytes' => 3],
				'networks' => ['type' => 'list', 'required' => true, 'label' => 'Networks', 'minItems' => 0, 'maxItems' => IgmpProxySettings::MAX_NETWORKS,
					'items' => ['type' => 'string', 'maxBytes' => 18]],
			],
			self::Delete => $revision + ['index' => ['type' => 'integer', 'required' => true, 'label' => 'Entry', 'min' => 0, 'max' => IgmpProxySettings::MAX_ENTRIES - 1]],
			self::Apply => [],
		};
		if ($this === self::Entry) $labels = ['ifname' => $interfaces, 'type' => IgmpProxySettings::TYPES];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields] + ($labels === [] ? [] : ['choiceLabels' => $labels]);
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?IgmpProxyService $service = null,
		?Closure $activate = null): array {
		$service ??= new IgmpProxyService();
		if ($this === self::Apply) {
			$activate ??= static fn(ConfigurationStore $saved, callable $grant): ?string => ServiceActivation::apply($saved, $grant, [ServiceRules::IGMP]);
			$firewall = $activate($store, $authorize);
			return $store->withLockedDocument(static function (DOMDocument $document) use ($authorize, $service, $firewall): array {
				$authorize($document);
				try {
					$message = $service->apply($document);
				} catch (Throwable $failure) {
					throw new FormError(503, 'service_unavailable', $failure instanceof StepFailure ? $failure->getMessage()
						: 'The IGMP proxy could not be reconfigured.');
				}
				if ($firewall !== null) $message .= ' The firewall has not applied the change: ' . $firewall;
				return self::view($document, $service) + ['applied' => $firewall === null, 'message' => $message];
			});
		}
		$case = $this;
		try {
			return $store->editDocument(static function (DOMDocument $document) use ($case, $values, $authorize, $service): array {
				$authorize($document);
				match ($case) {
					self::Settings => IgmpProxyEditor::saveSettings($document, $values['revision'], $values['enable'], $values['igmpxverbose']),
					self::Entry => IgmpProxyEditor::saveEntry($document, $values['revision'], $values['index'] < 0 ? null : $values['index'], $values),
					self::Delete => IgmpProxyEditor::deleteEntry($document, $values['revision'], $values['index']),
				};
				return self::view($document, $service) + ['message' => 'Saved. Apply the changes to put them into effect.'];
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema($store->document())['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'save_failed', 'The IGMP proxy settings could not be saved.');
		}
	}

	public static function view(DOMDocument $document, ?IgmpProxyService $service = null): array {
		$service ??= new IgmpProxyService();
		$settings = IgmpProxySettings::fromDocument($document);
		$choices = IgmpProxyEditor::interfaceChoices($document);
		$entries = [];
		foreach ($settings->entries as $index => $entry) {
			$entries[] = ['index' => $index, 'interface' => $choices[$entry['ifname']] ?? strtoupper($entry['ifname'])] + $entry;
		}
		return ['revision' => IgmpProxyEditor::revision($document), 'enable' => $settings->enabled, 'igmpxverbose' => $settings->verbose,
			'entries' => $entries, 'installed' => $service->installed(), 'running' => $service->running(), 'pending' => $service->pending($document)];
	}
}
