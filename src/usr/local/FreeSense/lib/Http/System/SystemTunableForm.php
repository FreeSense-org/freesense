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
use FreeSense\System\Sysctl\Tunable;
use FreeSense\System\Sysctl\TunableName;
use FreeSense\System\Sysctl\TunableService;
use FreeSense\System\Sysctl\TunableValue;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** System > Advanced > System Tunables writes. Save changes the configuration only; Apply sets and verifies the kernel values. */
enum SystemTunableForm: string implements SystemCommand {
	case Create = 'createSystemTunable';
	case Edit = 'editSystemTunable';
	case Remove = 'removeSystemTunable';
	case Apply = 'applySystemTunables';

	public const string PAGE = '/system/advanced/tunables';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Apply => '/apply',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditSystemTunables;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::Edit || $this === self::Remove) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true];
		}
		if ($this === self::Create || $this === self::Edit) {
			$fields += [
				'tunable' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => TunableName::MAX_BYTES, 'label' => 'Tunable'],
				'value' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => TunableValue::MAX_BYTES, 'label' => 'Value'],
				'descr' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => Tunable::MAX_DESCRIPTION, 'label' => 'Description'],
				'acknowledge' => ['type' => 'boolean', 'required' => true, 'label' => 'I understand that this setting can interrupt the firewall'],
			];
		}
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		if ($this === self::Apply) {
			$schema['confirmation'] = 'Apply the saved tunables to the running kernel now?';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?TunableService $service = null): array {
		$service ??= TunableService::standard($store->directory);
		try {
			if ($this === self::Apply) {
				return $store->withLockedDocument(function (DOMDocument $doc) use ($authorize, $values, $service): array {
					$authorize($doc);
					$result = $service->apply($doc, $values['revision']);
					$result['message'] = $result['failures'] === [] ? 'The tunables were applied and verified.'
						: count($result['failures']) . ' tunable(s) could not be applied; the previous values were kept.';
					return $result;
				});
			}
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values, $service): array {
				$authorize($doc);
				return $this === self::Remove ? $service->remove($doc, $values['revision'], $values['id'])
					: $service->save($doc, $values['revision'], $values['id'] ?? null, $values['tunable'], $values['value'], $values['descr'], $values['acknowledge']);
			});
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'apply_failed', 'The tunables could not be saved or applied.');
		}
	}
}
