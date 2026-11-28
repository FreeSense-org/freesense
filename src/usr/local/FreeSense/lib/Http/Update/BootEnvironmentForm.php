<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\BootEnvironments\BootEnvironmentName;
use FreeSense\System\BootEnvironments\BootEnvironmentProperties;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\ReleaseLock;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** System > Boot Environments writes. Each runs under the configuration lock after the caller's grant is rechecked. */
enum BootEnvironmentForm: string implements SystemCommand {
	case Create = 'createBootEnvironment';
	case Rename = 'renameBootEnvironment';
	case Activate = 'activateBootEnvironment';
	case Destroy = 'destroyBootEnvironment';
	case Describe = 'describeBootEnvironment';

	public const string PAGE = '/system/boot-environments';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '/create', self::Rename => '/rename', self::Activate => '/activate', self::Destroy => '/destroy', self::Describe => '/describe',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditBootEnvironments;
	}

	public function schema(?DOMDocument $document = null): array {
		$name = ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => BootEnvironmentName::MAX_BYTES];
		$fields = match ($this) {
			self::Create => ['name' => $name + ['label' => 'Name'],
				'source' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => BootEnvironmentName::MAX_BYTES, 'label' => 'Clone of']],
			self::Rename => ['name' => $name + ['label' => 'Boot environment'], 'newName' => $name + ['label' => 'New name']],
			self::Activate => ['name' => $name + ['label' => 'Boot environment'],
				'mode' => ['type' => 'enum', 'required' => true, 'label' => 'Activate', 'choices' => BootEnvironmentService::ACTIVATION_MODES]],
			self::Destroy => ['name' => $name + ['label' => 'Boot environment']],
			self::Describe => ['name' => $name + ['label' => 'Boot environment'],
				'description' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => BootEnvironmentProperties::MAX_VALUE_BYTES,
					'format' => 'printableLine', 'label' => 'Description']],
		};
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		if ($this === self::Destroy) {
			$schema['confirmation'] = 'Destroy this boot environment? Its data cannot be recovered.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?BootEnvironmentService $service = null,
		?BootEnvironmentProperties $properties = null, ?ReleaseLock $lock = null): array {
		$service ??= BootEnvironmentService::standard();
		$properties ??= BootEnvironmentProperties::standard();
		$lock ??= ReleaseLock::standard();
		try {
			return $store->withLockedDocument(function (DOMDocument $document) use ($authorize, $values, $service, $properties, $lock): array {
				$authorize($document);
				if ($this === self::Activate && $values['mode'] !== BootEnvironmentService::ACTIVATE_CANCEL_ONCE) {
					$this->refuseOlderRelease($service, $properties, $lock, $values['name']);
				}
				return match ($this) {
					self::Create => $this->done($service->create($values['name'], $values['source']), 'Boot environment created.'),
					self::Rename => $this->done($service->rename($values['name'], $values['newName']), 'Boot environment renamed.'),
					self::Activate => $this->done($service->activate($values['name'], $values['mode']), match ($values['mode']) {
						BootEnvironmentService::ACTIVATE_NEXT => 'The boot environment is used from the next boot on.',
						BootEnvironmentService::ACTIVATE_ONCE => 'The boot environment is used for the next boot only.',
						default => 'The one-time boot setting was removed.',
					}),
					self::Destroy => $this->done($service->destroy($values['name']), 'Boot environment destroyed.'),
					self::Describe => $this->done($this->describe($service, $properties, $values['name'], trim($values['description'])), 'Description saved.'),
				};
			});
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'boot_environment_refused', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'boot_environment_failed', $error->getMessage());
		}
	}

	/** The 1.2 one-way rule: an environment with an older release than the running one cannot be activated. */
	private function refuseOlderRelease(BootEnvironmentService $service, BootEnvironmentProperties $properties, ReleaseLock $lock, string $name): void {
		foreach ($service->environments() ?? [] as $environment) {
			if ($environment->name === $name && ($refusal = $lock->refusal($environment, $properties->of($name)['version'] ?? null)) !== null) {
				throw new DomainException($refusal);
			}
		}
	}

	/** The 1.2 description (`freesense:description`); an empty text removes it. */
	private function describe(BootEnvironmentService $service, BootEnvironmentProperties $properties, string $name, string $description): void {
		$be = BootEnvironmentName::fromInput('name', $name)->value;
		$list = $service->environments() ?? throw new DomainException('Boot environments need ZFS.');
		if (!in_array($be, array_map(static fn($each): string => $each->name, $list), true)) {
			throw new InvalidField('name', 'That boot environment does not exist.');
		}
		if (preg_match('/[\x00-\x1f\x7f]/', $description) === 1) {
			throw new InvalidField('description', 'Use printable text on one line.');
		}
		$description === '' ? $properties->clear($be, 'description') : $properties->set($be, 'description', $description);
	}

	private function done(mixed $unused, string $message): array {
		return ['message' => $message];
	}
}
