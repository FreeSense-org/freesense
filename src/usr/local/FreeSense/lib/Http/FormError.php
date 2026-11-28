<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/* Carry the public error envelope for one rejected management operation. */
final class FormError extends \RuntimeException {
	public function __construct(public readonly int $status, public readonly string $reason, string $message, public readonly array $fields = []) {
		parent::__construct($message);
	}

	public function response(): ManagementResponse {
		return new ManagementResponse($this->status, ['error' => ['code' => $this->reason, 'message' => $this->getMessage(),
			'fields' => (object)$this->fields]]);
	}

	/** Only field-specific diagnostics explicitly intended for this form are public. */
	public static function validation(InvalidArgumentException $error, array $registered, string $message): self {
		$fields = $error instanceof InvalidField && array_key_exists($error->field, $registered)
			? [$error->field => $error->getMessage()] : [];
		return new self(422, 'invalid_fields', $message, $fields);
	}
}
