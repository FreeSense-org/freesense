<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Upnp;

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
use FreeSense\System\StepFailure;
use FreeSense\System\Upnp\UpnpService;
use FreeSense\System\Upnp\UpnpSettings;
use FreeSense\System\Upnp\UpnpSettingsEditor;
use FreeSense\Firewall\Shaper\ShaperReferences;
use FreeSense\Validation\InvalidField;
use RuntimeException;
use Throwable;

/**
 * Services > UPnP IGD & PCP (pinned pkg_edit.php?xml=miniupnpd.xml). "Delete all port maps" is UpnpMappingsForm.
 * A save writes the 1.2 elements, activates the firewall (anchors and permits) and restarts the daemon, as 1.2 did at once.
 */
enum UpnpForm: string implements SystemCommand {
	case Save = 'saveUpnpSettings';

	public const string PAGE = '/services/upnp';

	public function path(): string {
		return '/api/v1' . self::PAGE;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditUpnp;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $max): array => ['type' => 'string', 'required' => true, 'label' => $label, 'maxBytes' => $max];
		$external = $document === null ? ['wan' => 'WAN'] : UpnpSettingsEditor::externalChoices($document);
		$internal = $document === null ? ['lan' => 'LAN'] : UpnpSettingsEditor::internalChoices($document);
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'enable' => $flag('Enable port mapping service'),
			'enable_upnp' => $flag('Allow UPnP IGD Port Mapping'),
			'enable_natpmp' => $flag('Allow PCP/NAT-PMP Port Mapping'),
			'ext_iface' => ['type' => 'enum', 'required' => true, 'label' => 'External Interface', 'choices' => array_map('strval', array_keys($external)) ?: ['']],
			'iface_array' => ['type' => 'list', 'required' => true, 'label' => 'Internal Interfaces', 'minItems' => 0, 'maxItems' => 64, 'unique' => true,
				'items' => ['type' => 'enum', 'choices' => array_map('strval', array_keys($internal)) ?: ['']]],
			'enable_stun' => $flag('Use STUN to determine the external interface address and NAT type'),
			'stun_host' => $text('STUN Server', 253),
			'stun_port' => $text('STUN Port', 5),
			'overridewanip' => $text('Override WAN Address', 45),
			'download' => $text('Download Speed', 9),
			'upload' => $text('Upload Speed', 9),
			'presentationurl' => $text('Custom Presentation URL', 253),
			'modelnumber' => $text('Custom Model Number', 64),
			'upnpqueue' => ['type' => 'enum', 'required' => false, 'label' => 'Traffic Shaping', 'choices' => self::queues($document)],
			'logpackets' => $flag('Log mapped connections'),
			'sysuptime' => $flag('Report system uptime'),
			'permdefault' => $flag('Deny access to port mapping service by default'),
			'acl' => ['type' => 'list', 'required' => true, 'label' => 'ACL Entries', 'minItems' => 0, 'maxItems' => UpnpSettings::MAX_ACL,
				'items' => ['type' => 'string', 'maxBytes' => 64]],
		], 'choiceLabels' => ['ext_iface' => $external, 'iface_array' => $internal]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/** @return list<string> none, every ALTQ queue and the saved value */
	private static function queues(?DOMDocument $document): array {
		if ($document === null) return [''];
		try {
			$names = array_map('strval', array_keys(ShaperReferences::queueNames($document)));
		} catch (\InvalidArgumentException) {
			$names = [];
		}
		return array_values(array_unique(['', ...$names, UpnpSettings::fromDocument($document)->texts['upnpqueue']]));
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?UpnpService $service = null,
		?Closure $activate = null): array {
		$service ??= new UpnpService();
		$activate ??= static fn(ConfigurationStore $saved, callable $grant): ?string => ServiceActivation::apply($saved, $grant, [ServiceRules::UPNP]);
		try {
			$store->editDocument(static function (DOMDocument $document) use ($values, $authorize): array {
				$authorize($document);
				UpnpSettingsEditor::save($document, $values['revision'], $values);
				return [];
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema($store->document())['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		// The anchors and permits first, so the mappings the daemon creates take effect.
		$firewall = $activate($store, $authorize);
		return $store->withLockedDocument(static function (DOMDocument $document) use ($service, $firewall): array {
			try {
				$message = $service->apply($document);
				$ok = true;
			} catch (Throwable $failure) {
				$message = 'Settings saved. ' . ($failure instanceof StepFailure ? $failure->getMessage() : 'The UPnP service could not be reconfigured.');
				$ok = false;
			}
			if ($firewall !== null) {
				$message .= ' The firewall has not applied the change: ' . $firewall;
				$ok = false;
			}
			return self::view($document, $service) + ['applied' => $ok, 'message' => $message];
		});
	}

	/** The saved values in page form, the edit revision and the service state. */
	public static function view(DOMDocument $document, ?UpnpService $service = null): array {
		$service ??= new UpnpService();
		$settings = UpnpSettings::fromDocument($document);
		$internal = UpnpSettingsEditor::internalChoices($document);
		return ['revision' => UpnpSettingsEditor::revision($document), 'installed' => $service->installed(), 'running' => $service->running(),
			'ext_iface' => $settings->externalInterface,
			'iface_array' => array_values(array_filter($settings->interfaces, static fn(string $role): bool => isset($internal[$role]))),
			'acl' => $settings->acl] + $settings->flags + $settings->texts;
	}
}
