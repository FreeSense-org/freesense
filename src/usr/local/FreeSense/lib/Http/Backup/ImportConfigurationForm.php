<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use DOMDocument;
use DomainException;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\AccountsNotApplied;
use FreeSense\Auth\Accounts\ConfigurationReplacement;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\Backup\BackupFile;
use FreeSense\Config\ConfigLineage;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Config\Import\ImportRefused;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use InvalidArgumentException;
use Throwable;

/**
 * Diagnostics > Backup & Restore > Import 1.2: check a Development 1.2 config.xml, show the importer's report, then import
 * the same file. The rules are the importer's (ConfigurationImporter12::forAppliance): settings that cannot be applied are
 * only left out when the operator says so, and never those that may not be dropped.
 */
enum ImportConfigurationForm: string implements SystemCommand {
	case Check = 'checkConfigurationImport';
	case Apply = 'applyConfigurationImport';

	public const string PATH = '/api/v1/diagnostics/backup/import';
	public const int MAX_BYTES = 33554432;

	public function path(): string {
		return self::PATH . ($this === self::Check ? '/check' : '');
	}

	public function permission(): ApiPermission {
		return ApiPermission::RestoreConfigurationHistory;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['file' => ['type' => 'file', 'required' => true, 'label' => 'FreeSense 1.2 configuration file', 'maxNameBytes' => 255,
			'maxFiles' => 1, 'maxBytes' => self::MAX_BYTES, 'maxTotalBytes' => self::MAX_BYTES, 'allowEmpty' => false],
			'decrypt_password' => ['type' => 'string', 'required' => false, 'maxBytes' => 256, 'label' => 'Password of an encrypted file', 'sensitive' => true]];
		if ($this === self::Apply) {
			$fields += ['digest' => ['type' => 'revision', 'required' => true], 'revision' => ['type' => 'revision', 'required' => true],
				'without_unsupported' => ['type' => 'boolean', 'required' => true, 'label' => 'Continue without the listed settings']];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'multipart', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$stream = $values['file']->open();
		try {
			$xml = (string)stream_get_contents($stream, self::MAX_BYTES + 1);
		} finally {
			fclose($stream);
		}
		// Who may import is decided before the file is even decrypted.
		self::permit($store->document(), $authorize);
		try {
			$xml = BackupFile::open($xml, (string)($values['decrypt_password'] ?? ''));
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage(), ['decrypt_password' => $error->getMessage()]);
		}
		return $this->run($store, $xml, $values, $authorize);
	}

	/** An import replaces every user, group, password and API key. */
	private static function permit(DOMDocument $document, callable $authorize): void {
		FullAdministrator::permit($document, $authorize, 'An import replaces all users and keys. Only an administrator with all pages may run it.');
	}

	private static function revision(DOMDocument $document): string {
		return hash('sha256', "freesense-import-target\n" . $document->saveXML());
	}

	public function run(ConfigurationStore $store, string $xml, array $values, callable $authorize, ?Dispatcher $dispatcher = null,
		?ConfigurationReplacement $replacement = null): array {
		$current = $store->document();
		self::permit($current, $authorize);
		try {
			$lineage = ConfigLineage::detect($xml);
			if (!$lineage['usable']) {
				throw new InvalidArgumentException($lineage['note']);
			}
			if ($this === self::Check) {
				return self::report($xml) + ['digest' => hash('sha256', $xml), 'revision' => self::revision($current)];
			}
			if (!hash_equals($values['digest'], hash('sha256', $xml))) {
				throw new InvalidArgumentException('This is not the file that was checked. Check it again.');
			}
			$imported = ConfigurationImporter12::forAppliance($xml, $values['without_unsupported']);
			if (!AccountService::hasAdministrator(ConfigurationDocument::parse($imported['xml']), time())) {
				throw new InvalidArgumentException('The file has no enabled administrator with a password, so nobody could sign in. Nothing was changed.');
			}
			$warnings = ($replacement ?? ConfigurationReplacement::standard($store))->replace(
				static function (string $contents) use ($values, $authorize, $imported): string {
					$document = ConfigurationDocument::parse($contents);
					self::permit($document, $authorize);
					if (!hash_equals($values['revision'], self::revision($document))) {
						throw new DomainException('The configuration changed.');
					}
					return $imported['xml'];
				},
				// Before the configuration is replaced: the original is never lost and the next start never restores the old policy.
				static function () use ($store, $xml, $imported): void {
					ImportedConfiguration::keep($store->directory, $xml, $imported['report']);
					ImportedConfiguration::requestRebuild($store->directory);
				});
		} catch (AccountsNotApplied $failure) {
			throw new FormError(500, 'accounts_not_applied', $failure->getMessage());
		} catch (ImportRefused $refused) {
			throw new FormError(422, 'import_refused', $refused->getMessage());
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The configuration changed. Check the file again.');
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage(), ['file' => $error->getMessage()]);
		}
		try {
			($dispatcher ?? Dispatcher::standard($store))->send(Severity::Warning, 'Configuration imported',
				'A FreeSense 1.2 configuration replaced the configuration. Users, passwords and API keys changed now. The appliance applies NIC settings immediately and finishes configuration at the next startup.', 'config', '/diagnostics/configuration-history');
		} catch (Throwable) {
			// The import is done; a notification failure never turns it into an error.
		}
		return ['message' => 'Imported. Sign in with the users, passwords and API keys from the file. The firewall applies NIC settings immediately. Reboot to finish applying the configuration. The original file and the report are kept.']
			+ ($warnings === [] ? [] : ['warnings' => $warnings]);
	}

	/** What the importer would do with the file, without changing anything. */
	private static function report(string $xml): array {
		$result = ConfigurationImporter12::analyse($xml);
		$report = $result['report'];
		$blocked = null;
		try {
			ConfigurationImporter12::requireManagement($result['xml']);
		} catch (InvalidArgumentException $error) {
			$blocked = $error->getMessage();
		}
		return ['version' => $report['version'], 'imported' => $report['imported'], 'unsupported' => $report['unsupported'],
			'required' => $report['required'], 'warnings' => $report['warnings'], 'notes' => $report['notes'], 'blocked' => $blocked,
			'canImport' => $blocked === null && $report['required'] === [], 'needsContinue' => $report['unsupported'] !== []];
	}
}
