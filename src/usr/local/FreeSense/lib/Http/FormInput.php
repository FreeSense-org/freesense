<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Config\JsonInput;
use FreeSense\Firewall\RuleListJson;
use InvalidArgumentException;
use stdClass;

/* Decode management writes only after authentication. Shared descriptors govern transport and field validation. */
final class FormInput {
	private const int JSON_WIRE_LIMIT = 8388608;
	public const int LISTENER_LIMIT = 134217728;

	public static function requireCommand(array $server, string $operation, ?string $expectedOrigin = null): void {
		if (($server['HTTP_X_FREESENSE_COMMAND'] ?? '') !== $operation) {
			throw new FormError(400, 'command_required', 'Select the registered management command.');
		}
		$origin = $server['HTTP_ORIGIN'] ?? '';
		if ($origin !== ($expectedOrigin ?? 'http://' . $server['HTTP_HOST'])) {
			throw new FormError(403, 'origin_required', 'Submit the action from the local management page.');
		}
	}

	public static function read(array $server, array $schema, ?string $jsonBody = null): array {
		$type = strtolower(trim(explode(';', $server['CONTENT_TYPE'] ?? '', 2)[0]));
		$multipart = $schema['encoding'] === 'multipart';
		if ($type !== ($multipart ? 'multipart/form-data' : 'application/json')) {
			throw new FormError(415, 'unsupported_encoding', 'Use the encoding specified for this operation.');
		}
		[$maxBody, $files, $scalarParts] = self::limits($schema);
		if ((int)($server['CONTENT_LENGTH'] ?? 0) > $maxBody) {
			throw new FormError(413, 'too_large', 'The submitted data exceeds the request size limit.');
		}
		try {
			$fields = $multipart ? self::multipart($scalarParts, $files, $maxBody, $schema['maxUploadBytes'] ?? null) : self::json($maxBody, $jsonBody);
		} catch (InvalidArgumentException|\RequestParseBodyException $error) {
			throw new FormError(400, 'invalid_body', 'The request body is malformed or exceeds its limits.');
		}
		if (array_diff_key($fields, $schema['fields']) !== []) {
			throw new FormError(422, 'unexpected_fields', 'Remove unrecognized input fields.');
		}
		$errors = [];
		foreach ($schema['fields'] as $name => $field) {
			if (!array_key_exists($name, $fields) && !($field['required'] ?? false)) {
				continue;
			}
			try {
				$value = $fields[$name] ?? null;
				if ($field['type'] === 'file') {
					// Only the multipart decoder can supply verified file objects here.
					if (!isset($fields[$name])) {
						throw new InvalidArgumentException('Choose a file to upload.');
					}
				} else {
					$fields[$name] = self::field($value, $field, $multipart);
				}
			} catch (InvalidArgumentException $failure) {
				$errors[$name] = $failure->getMessage();
			}
		}
		if ($errors === [] && isset($schema['checks'])) {
			$errors = FormConditions::errors($schema['checks'], $fields);
		}
		if ($errors !== []) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', $errors);
		}
		return $fields;
	}

	/** Use the same accepted lengths at the HTTP listener and its authenticated parser. */
	public static function limits(array $schema): array {
		$multipart = $schema['encoding'] === 'multipart';
		$ceiling = $multipart ? self::LISTENER_LIMIT : self::JSON_WIRE_LIMIT;
		$files = [];
		// Reserve space for the enclosing object or multipart delimiters and optional whitespace.
		$body = !$multipart && $schema['fields'] === [] ? 256 : 8192;
		$fileBytes = 0;
		$scalarParts = 0;
		foreach ($schema['fields'] as $name => $field) {
			if ($field['type'] === 'file') {
				$files[$name] = $file = new UploadField($field);
				$fileBytes += $file->totalBytes;
				$body += $file->maxFiles * (512 + strlen($name) + 3 * $file->nameBytes);
			} else {
				$count = $field['type'] === 'list' ? $field['maxItems'] : 1;
				$scalarParts += $count;
				$item = $field['type'] === 'list' ? $field['items'] : $field;
				$size = self::wireSize($item, $multipart);
				$body += $multipart ? $count * (512 + strlen($name) + $size) : strlen($name) + 8 + $count * (3 + $size);
			}
		}
		$uploadBudget = $schema['maxUploadBytes'] ?? $fileBytes;
		if (!is_int($uploadBudget) || $uploadBudget < 0 || $uploadBudget > $fileBytes
			|| (array_key_exists('maxUploadBytes', $schema) && ($schema['maxUploadBytes'] === null || !$multipart || $fileBytes === 0))) {
			throw new InvalidArgumentException('Invalid combined upload byte limit.');
		}
		$body += $uploadBudget;
		if ($body > $ceiling) {
			throw new InvalidArgumentException("The registered fields exceed the $ceiling-byte request budget.");
		}
		return [$body, $files, $scalarParts];
	}

	private static function wireSize(array $item, bool $multipart): int {
		if ($item['type'] === 'record') {
			if ($multipart) {
				throw new InvalidArgumentException('Record fields require JSON encoding.');
			}
			$bytes = 2;
			foreach ($item['fields'] as $key => $member) {
				$bytes += strlen($key) + 8 + self::wireSize($member, false);
			}
			return $bytes;
		}
		return match ($item['type']) {
			'string' => $item['maxBytes'] * ($multipart ? 1 : 6),
			'enum' => max(array_map('strlen', $item['choices'])) * ($multipart ? 1 : 6),
			'boolean' => 5, 'integer' => 20, 'revision' => 64, 'rules' => $item['maxBytes'],
		};
	}

	private static function json(int $maxBody, ?string $source): array {
		$body = $source ?? file_get_contents('php://input', length: $maxBody + 1);
		if (is_string($body) && strlen($body) > $maxBody) {
			throw new FormError(413, 'too_large', 'The submitted data exceeds the request size limit.');
		}
		$value = is_string($body) ? JsonInput::decode($body, $maxBody) : null;
		if (!$value instanceof stdClass) {
			throw new InvalidArgumentException('Expected a JSON object.');
		}
		return get_object_vars($value);
	}

	private static function multipart(int $scalarParts, array $fileFields, int $maxBody, ?int $uploadBudget): array {
		$maxFiles = array_sum(array_column($fileFields, 'maxFiles'));
		[$fields, $files] = request_parse_body(['post_max_size' => $maxBody,
			'upload_max_filesize' => max([1, ...array_column($fileFields, 'maxBytes')]), 'max_file_uploads' => max(1, $maxFiles),
			'max_input_vars' => max(1, $scalarParts), 'max_multipart_body_parts' => max(1, $maxFiles + $scalarParts)]);
		if (array_intersect_key($fields, $fileFields) || array_diff_key($files, $fileFields)) {
			throw new FormError(422, 'invalid_fields', 'Submit files in the designated upload fields.');
		}
		$total = 0;
		foreach ($files as $name => $upload) {
			try {
				$value = $fileFields[$name]->receive($upload);
				$total += is_array($value) ? array_sum(array_column($value, 'size')) : $value->size;
				if ($uploadBudget !== null && $total > $uploadBudget) {
					throw new InvalidArgumentException('The files across all upload fields exceed the combined limit.');
				}
				$fields[$name] = $value;
			} catch (InvalidArgumentException $error) {
				throw new FormError(422, 'invalid_fields', 'The upload could not be accepted.', [$name => $error->getMessage()]);
			}
		}
		return $fields;
	}

	private static function field(mixed $value, array $field, bool $multipart): mixed {
		if ($field['type'] !== 'rules') {
			return ScalarInput::normalize($value, $field, $multipart);
		}
		if (strlen(json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)) > $field['maxBytes']) {
			throw new InvalidArgumentException('The rule list exceeds its size limit.');
		}
		return RuleListJson::records($value);
	}
}
