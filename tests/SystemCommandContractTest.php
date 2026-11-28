<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\UploadField;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if>'
	. '<ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
$paths = [];
foreach (ManagementRouter::systemCommands() as $id => $command) {
	$schema = $command->schema($doc);
	if (!preg_match('/\A[a-z][A-Za-z0-9]*\z/', $id) || isset($paths[$command->path()]) || $schema['path'] !== $command->path()
		|| !str_starts_with($command->path(), '/api/v1/') || $schema['method'] !== 'PUT' || (!str_ends_with($command->permission()->value, ':write')
			&& !($command instanceof \FreeSense\Http\Diagnostics\DnsLookupForm && $command->permission() === FreeSense\Auth\ApiPermission::DnsLookup))
		|| !in_array($schema['encoding'], ['json', 'multipart'], true) || $schema['maxRequestBytes'] !== FormInput::limits($schema)[0]) {
		throw new RuntimeException("Invalid System command registration: $id");
	}
	$paths[$command->path()] = true;
	foreach ($schema['fields'] as $name => $field) {
		// The renderer uses explicit optionality to omit controls disabled by another field.
		if (!is_bool($field['required'] ?? null)) {
			throw new RuntimeException("Declare whether System form field $id.$name is required.");
		}
		if ($field['type'] === 'file') {
			if ($schema['encoding'] !== 'multipart') {
				throw new RuntimeException("System upload $id.$name requires multipart.");
			}
			new UploadField($field);
		} elseif ($field['type'] !== 'rules') {
			ScalarInput::validateDescriptor($field);
		}
	}
	FormConditions::register($schema['checks'] ?? [], $schema['fields']);
}
$field = ['device' => ['type' => 'string']];
foreach ([new InvalidArgumentException('internal detail'), new InvalidField('unregistered', 'internal detail')] as $error) {
	$public = FormError::validation($error, $field, 'Check the settings.');
	if ($public->status !== 422 || $public->fields !== [] || $public->getMessage() !== 'Check the settings.') {
		throw new RuntimeException('Only a declared field may expose its public validation message.');
	}
}
if (FormError::validation(new InvalidField('device', 'Select an assigned interface.'), $field, 'Check the settings.')
	->fields !== ['device' => 'Select an assigned interface.']) {
	throw new RuntimeException('Missing registered field diagnostic.');
}
printf("Validated %d System command paths, privileges, field requirements and request limits.\n", count($paths));
