<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use Closure;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/* A bounded upload whose bytes can be streamed without trusting a browser-supplied filesystem path. */
final readonly class UploadedFile {
	/** @param Closure():mixed $reader Opens a fresh read-only stream owned by the caller. */
	public function __construct(public string $filename, public int $size, private Closure $reader) {}

	public static function fromPhp(array $upload, int $maxBytes, bool $requireFilename = false): self {
		$error = $upload['error'] ?? null;
		if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
			throw new InvalidArgumentException('The selected file exceeds the size limit.');
		}
		$temp = $upload['tmp_name'] ?? null;
		$name = $upload['name'] ?? null;
		if ($error !== UPLOAD_ERR_OK || !is_string($temp) || !is_uploaded_file($temp) || !is_string($name)
			|| ($requireFilename && !self::validFilename($name))) {
			throw new InvalidArgumentException('Choose one file with a valid filename.');
		}
		$size = filesize($temp);
		if (!is_int($size) || $size !== ($upload['size'] ?? null) || $size > $maxBytes) {
			throw new InvalidArgumentException('The file exceeds its upload limit or is incomplete.');
		}
		return new self($name, $size, static fn() => fopen($temp, 'rb'));
	}

	public static function validFilename(string $name): bool {
		return TextFormat::Filename->accepts($name);
	}

	/** @return resource */
	public function open(): mixed {
		$file = ($this->reader)();
		if (!is_resource($file) || get_resource_type($file) !== 'stream') {
			throw new \RuntimeException('Could not open the uploaded file.');
		}
		return $file;
	}
}
