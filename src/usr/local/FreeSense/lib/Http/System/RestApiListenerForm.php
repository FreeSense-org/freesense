<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\RestApi\RestApiRuntime;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** System > REST API > Listeners: add or edit, delete, enable or disable, and restart (1.2 restapi_listener_action). */
enum RestApiListenerForm: string implements SystemCommand {
	case Save = 'saveRestApiListener';
	case Delete = 'deleteRestApiListener';
	case State = 'setRestApiListener';
	case Restart = 'restartRestApiListeners';

	public const string PAGE = '/system/rest-api/listeners';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Save => '', self::Delete => '/delete', self::State => '/state', self::Restart => '/restart',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRestApiSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['revision' => ['type' => 'revision', 'required' => true]];
		$text = static fn(string $label, int $bytes, int $minimum = 0): array => ['type' => 'string', 'required' => true, 'label' => $label,
			'minBytes' => $minimum, 'maxBytes' => $bytes, 'format' => 'printableLine'];
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$fields = match ($this) {
			self::Save => $revision + ['id' => $text('Listener', 8), 'enable' => $flag('Enable'), 'descr' => $text('Description', 80),
				'address' => $text('Listen on', 64, 1), 'port' => ['type' => 'integer', 'required' => true, 'label' => 'Port', 'min' => 1, 'max' => 65535],
				'certref' => $text('Certificate', 64, 1), 'readonly' => $flag('Read-only'), 'allowednetworks' => $text('Allowed networks', 2048),
				'ratelimit' => ['type' => 'integer', 'required' => true, 'label' => 'Rate limit', 'min' => 0, 'max' => 1000], 'firewall' => $flag('Firewall rule')],
			self::Delete => $revision + ['id' => $text('Listener', 8, 8)],
			self::State => $revision + ['id' => $text('Listener', 8, 8), 'enable' => $flag('Enable')],
			self::Restart => ['confirmation' => ['type' => 'enum', 'required' => true, 'label' => 'Confirmation', 'choices' => ['restart']]],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/** @param ?Closure(int,list<string>):list<string> $portUsers */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?RestApiRuntime $runtime = null, ?Closure $portUsers = null): array {
		$runtime ??= new RestApiRuntime();
		$authorizer = Closure::fromCallable($authorize);
		if ($this === self::Restart) {
			$authorizer($store->document());
			$warnings = $runtime->apply($store, $runtime->before($store), $authorizer, restart: true);
			return ['message' => $warnings === [] ? 'The listeners were restarted.' : implode(' ', $warnings), 'warnings' => $warnings];
		}
		$before = $runtime->before($store);
		$devices = $this === self::Save ? $runtime->service()->devices() : [];
		try {
			$message = $store->editDocument(function (DOMDocument $document) use ($authorizer, $values, $devices, $portUsers): string {
				$authorizer($document);
				if (!hash_equals(RestApiListenersPage::revision($document), $values['revision'])) {
					throw new DomainException('The listeners changed. Refresh before saving.');
				}
				$id = $values['id'];
				if ($id !== '' && RestApiListeners::find($document, $id) === null) {
					throw new DomainException('The listener no longer exists.');
				}
				if ($this === self::Delete) {
					RestApiListeners::delete($document, $id);
					return 'The listener was deleted.';
				}
				if ($this === self::State) {
					RestApiListeners::setEnabled($document, $id, $values['enable']);
					return $values['enable'] ? 'The listener was enabled.' : 'The listener was disabled.';
				}
				RestApiListeners::save($document, RestApiListeners::validate($document, $values, $id === '' ? null : $id, $devices,
					$portUsers ?? self::portUsers(...)));
				return 'The listener was saved and applied.';
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		$warnings = $runtime->apply($store, $before, $authorizer);
		return ['message' => $warnings === [] ? $message : implode(' ', ['The listener change was saved.', ...$warnings]), 'warnings' => $warnings];
	}

	/**
	 * What listens on TCP port $port on every address or on one of $addresses now.
	 * @param list<string> $addresses
	 * @return list<string>
	 */
	private static function portUsers(int $port, array $addresses): array {
		$network = new SystemInfo();
		$users = [];
		try {
			foreach ([...$network->sockets('inet'), ...$network->sockets('inet6')] as $socket) {
				$local = $socket['local']['address'] ?? '';
				if ($socket['listening'] === true && str_starts_with($socket['proto'], 'tcp') && $socket['local']['port'] === $port
					&& ($local === '' || in_array($local, $addresses, true))) {
					$users[($socket['command'] ?? 'a service') . ' (' . ($local === '' ? '*' : $local) . ')'] = true;
				}
			}
		} catch (RuntimeException) {
			return [];
		}
		return array_keys($users);
	}
}
