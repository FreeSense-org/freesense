<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\ShellAuthPlan;
use FreeSense\Auth\Servers\ShellAuthService;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Validation\InvalidField;

/**
 * System > User Manager > Settings writes: the web session timeout, the sign-in server, shell authentication and the cache time
 * (Save), and a test of the chosen server (Test, with the pinned "Save & Test" button). Saving also rewrites the shell
 * authentication files when that option is on or was just turned off.
 */
enum AuthSettingsForm: string implements SystemCommand {
	case Save = 'saveAuthSettings';
	case Test = 'testAuthServer';

	public const string PAGE = '/system/user-manager/settings';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Test ? '/test' : '');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditUserManagerSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$mode = ['type' => 'string', 'required' => true, 'label' => 'Authentication Server', 'minBytes' => 1, 'maxBytes' => 64, 'format' => 'printableLine'];
		$fields = match ($this) {
			self::Save => ['revision' => ['type' => 'revision', 'required' => true],
				'session_timeout' => ['type' => 'integer', 'required' => true, 'label' => 'Session timeout', 'min' => 0, 'max' => WebGuiAuthSettings::MAX_TIMEOUT_MINUTES],
				'authmode' => $mode, 'shellauth' => ['type' => 'boolean', 'required' => true, 'label' => 'Shell Authentication'],
				'auth_refresh_time' => ['type' => 'integer', 'required' => true, 'label' => 'Auth Refresh Time', 'min' => 0, 'max' => WebGuiAuthSettings::MAX_REFRESH_SECONDS]],
			self::Test => ['authmode' => $mode,
				'test_username' => ['type' => 'string', 'required' => true, 'label' => 'Test user name', 'minBytes' => 0, 'maxBytes' => 253, 'format' => 'printableLine'],
				'test_password' => ['type' => 'string', 'required' => true, 'label' => 'Test password', 'minBytes' => 0, 'maxBytes' => 1024, 'sensitive' => true]],
		};
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?AuthServers $servers = null,
		?ExternalAuthenticator $external = null, ?ShellAuthService $shell = null): array {
		$servers ??= new AuthServers(new ConfiguredCaRefids());
		try {
			if ($this === self::Test) return $this->test($store, $values, $authorize, $servers, $external ?? ExternalAuthenticator::standard());
			$before = WebGuiAuthSettings::read($store->document());
			$store->editDocument(static function (DOMDocument $document) use ($authorize, $values, $servers): void {
				$authorize($document);
				$fields = $values;
				unset($fields['revision']);
				WebGuiAuthSettings::replace($document, $values['revision'], $fields, $servers);
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		$document = $store->document();
		$after = WebGuiAuthSettings::read($document);
		$result = WebGuiAuthSettings::draft($document) + ['message' => 'The user manager settings were saved.'];
		if ($after->shellAuth || $before->shellAuth) {
			$server = $after->authmode === AuthServers::LOCAL ? null : $servers->find($document, $after->authmode);
			$result['shellApplied'] = ($shell ?? new ShellAuthService())->tryApply(ShellAuthPlan::forDocument($document, $after->shellAuth, $server));
		}
		return $result;
	}

	private function test(ConfigurationStore $store, array $values, callable $authorize, AuthServers $servers, ExternalAuthenticator $external): array {
		$document = $store->document();
		$authorize($document);
		$mode = (string)$values['authmode'];
		$server = $servers->find($document, $mode);
		if ($server === null) {
			throw new InvalidField('authmode', $mode === AuthServers::LOCAL ? 'The Local Database cannot be tested here.' : 'Choose one of the configured servers.');
		}
		if ($server->type() === 'radius' && $values['test_username'] === '') {
			throw new InvalidField('test_username', 'Enter a user name to test a RADIUS server.');
		}
		$report = $external->test($document, $server, (string)$values['test_username'], (string)$values['test_password']);
		return $report + ['ok' => !in_array(false, array_column($report['steps'], 'ok'), true)];
	}
}
