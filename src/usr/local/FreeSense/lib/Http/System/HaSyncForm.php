<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Ha\HaPeerFailure;
use FreeSense\System\Ha\HaSyncApplier;
use FreeSense\System\Ha\HaSyncReceiver;
use FreeSense\System\Ha\HaSyncService;
use FreeSense\System\Ha\HaSyncSettings;
use FreeSense\System\Ha\HaStandbyWatch;
use FreeSense\System\Ha\PfsyncService;
use FreeSense\System\Ha\SyncSections;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * System > High Availability Sync commands. Save, Test connection and Sync now are the operator's (grant `page-system-hasync`);
 * Apply is what the other node calls to deliver its configuration (grant `system-xmlrpc-ha-sync`) and works only for the
 * allowlisted sections of SyncSections; Confirm is its second call after a new firewall policy, which keeps that policy.
 * The network is used only outside the configuration lock.
 */
enum HaSyncForm: string implements SystemCommand {
	case Save = 'saveHaSyncSettings';
	case Test = 'testHaSyncConnection';
	case Sync = 'runHaSync';
	case Apply = 'applyHaSyncPayload';
	case Confirm = 'confirmHaSync';

	public const string PAGE = '/system/high-availability';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string RECEIVE_PATH = HaSyncService::RECEIVE_PATH;
	public const string CONFIRM_PATH = HaSyncService::CONFIRM_PATH;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Save => '', self::Test => '/test', self::Sync => '/sync', self::Apply => '/apply', self::Confirm => '/apply/confirm',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::Apply || $this === self::Confirm ? ApiPermission::ApplyHaSync : ApiPermission::EditHaSync;
	}

	/** The assigned interface roles pfsync may use, in the pinned order; none when the document is not known. */
	public static function roles(?DOMDocument $document): array {
		return $document === null ? [] : array_keys(InterfaceBinding::diagnosticAssignments($document));
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = match ($this) {
			self::Save => $this->saveFields($document),
			self::Test, self::Sync => ['revision' => ['type' => 'revision', 'required' => true]],
			self::Apply => ['payload' => ['type' => 'string', 'required' => true, 'label' => 'Configuration data', 'minBytes' => 2, 'maxBytes' => HaSyncService::PAYLOAD_BYTES],
				'dryrun' => ['type' => 'boolean', 'required' => true, 'label' => 'Check only']],
			self::Confirm => ['sha' => ['type' => 'revision', 'required' => true]],
		};
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		if ($this === self::Sync) {
			$schema['confirmation'] = 'Send the selected configuration to the other firewall now? It replaces those sections there.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** @return array<string,array<string,mixed>> */
	private function saveFields(?DOMDocument $document): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => true, 'label' => $label, 'minBytes' => 0, 'maxBytes' => $max]
			+ ($format === null ? [] : ['format' => $format]);
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'pfsyncenabled' => $flag('Synchronize states'),
			'pfsyncinterface' => ['type' => 'enum', 'required' => true, 'label' => 'Synchronize interface', 'choices' => ['', ...self::roles($document)]],
			'pfhostid' => $text('Filter host ID', 8, 'pfHostIdOrEmpty'),
			'pfsyncpeerip' => $text('pfsync peer IP', 15, 'ipv4OrEmpty'),
			'synchronizetoip' => $text('Synchronize config to IP', 45, 'ipOrEmpty'),
			'synctlsinsecure' => $flag('Disable certificate verification'),
			'syncpeerpin' => $text('Peer certificate fingerprint', 95, 'fingerprintOrEmpty'),
			'username' => $text('Remote system username', HaSyncSettings::MAX_USER),
			'password' => $text('Remote system password', HaSyncSettings::MAX_PASSWORD) + ['sensitive' => true],
			'adminsync' => $flag('Synchronize admin'),
		];
		foreach (SyncSections::standard()->all() as $name => $section) {
			$fields[$name] = $flag('Synchronize ' . $section->label);
		}
		return $fields;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?HaSyncService $service = null, ?PfsyncService $pfsync = null,
		?HaSyncApplier $applier = null, ?HaStandbyWatch $watch = null): array {
		try {
			return match ($this) {
				self::Save => $this->save($store, $values, $authorize, $pfsync ?? PfsyncService::standard()),
				self::Test, self::Sync => $this->send($store, $values, $authorize, $service ?? HaSyncService::standard($store)),
				self::Apply => $this->apply($store, $values, $authorize, $applier),
				self::Confirm => $this->confirm($store, $values, $authorize, $watch ?? HaStandbyWatch::standard($store)),
			};
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (HaPeerFailure $failure) {
			throw new FormError(503, 'ha_sync_failed', $failure->getMessage(), $failure->fingerprint !== '' ? ['fingerprint' => $failure->fingerprint] : []);
		} catch (DomainException $error) {
			throw $error->getMessage() === 'sync_loop'
				? new FormError(409, 'sync_loop', 'This firewall pushes its own configuration to another one, so it does not accept a push.')
				: new FormError(409, 'ha_sync_refused', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'sync_rejected', $error->getMessage());
		}
	}

	/** @return array<string,mixed> */
	private function save(ConfigurationStore $store, array $values, callable $authorize, PfsyncService $pfsync): array {
		$before = HaSyncSettings::read($store->document());
		$result = $store->editDocument(function (DOMDocument $document) use ($authorize, $values): array {
			$authorize($document);
			$fields = $values;
			unset($fields['revision']);
			try {
				return HaSyncSettings::replace($document, $values['revision'], $fields, self::roles($document));
			} catch (DomainException $error) {
				throw new FormError(409, 'revision_conflict', $error->getMessage());
			}
		});
		$document = $store->document();
		$after = HaSyncSettings::read($document);
		$note = '';
		if (PfsyncService::differs($before, $after)) {
			$applied = $pfsync->apply($after, InterfaceBinding::diagnosticAssignments($document)[$after->pfsyncInterface] ?? '');
			$note = ' ' . $applied['message'];
		}
		return $result + ['message' => 'The high availability settings were saved.' . $note];
	}

	/** @return array<string,mixed> */
	private function send(ConfigurationStore $store, array $values, callable $authorize, HaSyncService $service): array {
		$document = $store->document();
		$authorize($document);
		if (!hash_equals(HaSyncSettings::draft($document)['revision'], $values['revision'])) {
			throw new FormError(409, 'revision_conflict', 'The high availability settings changed. Refresh before sending.');
		}
		return $this === self::Test ? $service->test($document) : $service->sync($document);
	}

	/** @return array<string,mixed> */
	private function confirm(ConfigurationStore $store, array $values, callable $authorize, HaStandbyWatch $watch): array {
		$authorize($store->document());
		return ['confirmed' => $watch->confirm($values['sha'])];
	}

	/** @return array<string,mixed> */
	private function apply(ConfigurationStore $store, array $values, callable $authorize, ?HaSyncApplier $applier): array {
		$receiver = new HaSyncReceiver();
		if ($values['dryrun'] === true) {
			$document = $store->document();
			$authorize($document);
			$applied = $receiver->receive($document, $values['payload']);
			return ['applied' => [], 'pending' => [], 'accepted' => $applied];
		}
		// Saved under the lock, then each section is put into effect by its owner; the receipt reports every section.
		return ($applier ?? HaSyncApplier::standard($store))->receive($store, $receiver, $values['payload'], $authorize);
	}
}
