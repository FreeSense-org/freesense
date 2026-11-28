<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** Forget the source tracking entries from one address to another (`pfctl -K src -K dst`), as the pinned row action did. */
final readonly class SourceTrackingForm implements SystemCommand {
	public const string PATH = PfDiagnosticsView::SOURCES_PATH . '/remove';
	public const string OPERATION = 'removeSourceTracking';

	public function __construct(private Pfctl $pfctl = new Pfctl()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::RemoveSourceTracking; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json',
			'confirmation' => 'Remove the source tracking entries? The sticky association is forgotten; the next connection may go to another destination.',
			'fields' => [
				'source' => ['type' => 'string', 'required' => true, 'format' => 'ip', 'maxBytes' => 45, 'label' => 'Source address'],
				'destination' => ['type' => 'string', 'required' => true, 'format' => 'ip', 'maxBytes' => 45, 'label' => 'Destination address'],
			]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		try {
			$this->pfctl->removeSourceTracking($values['source'], $values['destination']);
		} catch (InvalidArgumentException $error) {
			throw FormError::validation(new InvalidField('source', $error->getMessage()), $this->schema()['fields'], 'Check the addresses.');
		} catch (RuntimeException) {
			throw new FormError(503, 'source_tracking_unavailable', 'The source tracking entries could not be removed. Refresh to try again.');
		}
		return ['removed' => true, 'source' => $values['source'], 'destination' => $values['destination']];
	}
}
