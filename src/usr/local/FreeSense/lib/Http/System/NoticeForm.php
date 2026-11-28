<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\NoticeInbox;

/**
 * The notice centre's three writes: mark one or all notices read, dismiss one, and clear all. They share the write
 * permission (the pinned user-view-clear-notices privilege) and are idempotent; an id that is not in the inbox is a 404.
 */
enum NoticeForm: string implements SystemCommand {
	case MarkRead = 'markNoticesRead';
	case Dismiss = 'dismissNotice';
	case Clear = 'clearNotices';

	public function path(): string {
		return NoticeView::PATH . match ($this) { self::MarkRead => '/read', self::Dismiss => '/dismiss', self::Clear => '/clear' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditNotices;
	}

	public function schema(?DOMDocument $document = null): array {
		$id = static fn(bool $required): array => ['type' => 'string', 'required' => $required, 'label' => 'Notification', 'maxBytes' => 22];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => match ($this) {
			self::MarkRead => ['id' => $id(false)], self::Dismiss => ['id' => $id(true)], self::Clear => [],
		}];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?NoticeInbox $inbox = null): array {
		// Re-check the grant against the current configuration before anything changes.
		$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		return $this->run($values, $inbox ?? NoticeInbox::standard());
	}

	public function run(array $values, NoticeInbox $inbox): array {
		$id = $values['id'] ?? null;
		if ($id !== null && $id !== '' && !$inbox->has($id)) {
			throw new FormError(404, 'not_found', 'That notification is no longer in the list.');
		}
		return match ($this) {
			self::MarkRead => ['changed' => $inbox->markRead($id === '' ? null : $id)] + $inbox->counts(),
			self::Dismiss => ['changed' => (int)$inbox->dismiss((string)$id)] + $inbox->counts(),
			self::Clear => ['changed' => $inbox->clear()] + $inbox->counts(),
		};
	}
}
