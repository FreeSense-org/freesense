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
use FreeSense\System\Zfs\ZfsPools;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * Scrub now (dashboard ZFS widget): starts `zpool scrub` for one pool. It is a storage change of the appliance, so it takes the
 * boot environment edit grant (page-system-boot-environments), the ZFS page of 1.2; reading the pools needs only the status grant.
 */
enum ZfsPoolForm: string implements SystemCommand {
	case Scrub = 'scrubZfsPool';

	public const string PATH = ZfsStatusView::PATH . '/scrub';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditBootEnvironments;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => [
			'pool' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 255, 'label' => 'Pool'],
		], 'confirmation' => 'Scrub this pool now? The scrub reads every block and slows disk access until it finishes.'];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?ZfsPools $pools = null): array {
		$pools ??= ZfsPools::standard();
		try {
			$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
				$authorize($document);
			});
			$pools->scrub($values['pool']);
			return ['message' => 'The scrub started.'];
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'scrub_refused', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'scrub_failed', $error->getMessage());
		}
	}
}
