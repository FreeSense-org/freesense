<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\Certificates\CertificateFields;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\Accounts\AccountOperations;
use FreeSense\Auth\Accounts\AccountRefused;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\KeySpec;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** The User Manager writes. The service owns validation, persistence, the OS account and rollback. */
enum AccountsForm: string implements SystemCommand {
	case FleetConsent = 'saveFleetUserConsent';
	case SaveUser = 'saveAccountUser';
	case DeleteUsers = 'deleteAccountUsers';
	case AddUserCertificate = 'addAccountUserCertificate';
	case RemoveUserCertificate = 'removeAccountUserCertificate';
	case SaveGroup = 'saveAccountGroup';
	case DeleteGroups = 'deleteAccountGroups';
	case AddPrivileges = 'addAccountPrivileges';
	case RemovePrivilege = 'removeAccountPrivilege';
	case ChangeOwnPassword = 'changeOwnPassword';

	public const string PAGE = '/system/user-manager';
	public const string PATH = '/api/v1/system/user-manager';
	public const int MAX_NAMES = 100;
	public const int MAX_MEMBERS = 128;
	public const int MAX_PRIVILEGES = 128;
	public const int MAX_KEY_BYTES = 81920;
	/** Public field names a service InvalidField may name; anything else is reported without a field. */
	private const string PUBLIC_FIELD =
		'/\A(?:existing|name|fullName|password|passwordConfirm|expires|groups|authorizedKeys|ipsecpsk|clearIpsecPsk|keephistory|createCert|certName|certCaref|certKeytype|certKeylen|certEcname|certDigest|certLifetime|user|refid|description|scope|members'
		. '|names|privileges|privilege|target|current|new|confirm)(?:\.[0-9]{1,3})?\z/';

	public function path(): string {
		return self::PATH . match ($this) {
			self::FleetConsent => '/users/fleet-consent', self::SaveUser => '/users/save', self::DeleteUsers => '/users/delete', self::AddUserCertificate => '/users/certificates/add',
			self::RemoveUserCertificate => '/users/certificates/remove', self::SaveGroup => '/groups/save',
			self::DeleteGroups => '/groups/delete', self::AddPrivileges => '/privileges/add', self::RemovePrivilege => '/privileges/remove',
			self::ChangeOwnPassword => '/password',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::FleetConsent, self::SaveUser, self::DeleteUsers, self::AddUserCertificate, self::RemoveUserCertificate => ApiPermission::EditUserManager,
			self::SaveGroup, self::DeleteGroups => ApiPermission::EditGroupManager,
			self::AddPrivileges, self::RemovePrivilege => ApiPermission::EditUserPrivileges,
			self::ChangeOwnPassword => ApiPermission::ChangeOwnPassword,
		};
	}

	private static function names(string $label, string $format, int $max = self::MAX_NAMES): array {
		return ['type' => 'list', 'required' => true, 'label' => $label, 'minItems' => 1, 'maxItems' => $max, 'unique' => true,
			'items' => ['type' => 'string', 'minBytes' => 1, 'maxBytes' => 64, 'format' => $format]];
	}

	/** The "Create Certificate for User" block of the pinned page. */
	private static function certificateFields(bool $required = false): array {
		$fields = ['certName' => CertificateFields::line('Descriptive name', 128, $required), 'certCaref' => CertificateFields::reference('Certificate authority', $required),
			'certKeytype' => CertificateFields::choice('Key type', KeySpec::TYPES), 'certKeylen' => CertificateFields::choice('Key length', KeySpec::RSA_BITS),
			'certEcname' => CertificateFields::choice('Elliptic Curve Name', KeySpec::CURVES), 'certDigest' => CertificateFields::choice('Digest Algorithm', KeySpec::DIGESTS),
			'certLifetime' => CertificateFields::days('Lifetime', Certificates::MAX_DAYS)];
		return $fields;
	}

	private static function secret(string $label, int $min, int $max = 72): array {
		return ['type' => 'string', 'required' => true, 'label' => $label, 'minBytes' => $min, 'maxBytes' => $max, 'sensitive' => true];
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['type' => 'revision', 'required' => true];
		$checks = [];
		$fields = match ($this) {
			self::FleetConsent => ['revision'=>$revision,'enabled'=>['type'=>'boolean','required'=>true,'label'=>'Allow Fleet to manage non-administrator accounts']],
			self::SaveUser => ['revision' => $revision,
				'existing' => ['type' => 'string', 'required' => true, 'label' => 'Existing user', 'minBytes' => 0, 'maxBytes' => 32],
				'name' => ['type' => 'string', 'required' => true, 'label' => 'Username', 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'accountName'],
				'fullName' => ['type' => 'string', 'required' => true, 'label' => 'Full name', 'minBytes' => 0, 'maxBytes' => 255, 'format' => 'printableLine'],
				'password' => self::secret('Password', 0),
				'passwordConfirm' => self::secret('Confirm password', 0),
				'expires' => ['type' => 'string', 'required' => true, 'label' => 'Expiration date', 'minBytes' => 0, 'maxBytes' => 10, 'format' => 'accountExpiry'],
				'disabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Disabled'],
				'groups' => ['type' => 'list', 'required' => true, 'label' => 'Group membership', 'minItems' => 0, 'maxItems' => self::MAX_MEMBERS, 'unique' => true,
					'items' => ['type' => 'string', 'minBytes' => 1, 'maxBytes' => 64, 'format' => 'accountGroupName']],
				'authorizedKeys' => ['type' => 'string', 'required' => true, 'label' => 'Authorized SSH keys', 'minBytes' => 0, 'maxBytes' => self::MAX_KEY_BYTES],
				'ipsecpsk' => ['type' => 'string', 'required' => false, 'label' => 'IPsec Pre-Shared Key', 'maxBytes' => 256, 'sensitive' => true],
				'clearIpsecPsk' => ['type' => 'boolean', 'required' => false, 'label' => 'Remove the IPsec pre-shared key'],
				'keephistory' => ['type' => 'boolean', 'required' => false, 'label' => 'Keep Command History'],
				'createCert' => ['type' => 'boolean', 'required' => false, 'label' => 'Certificate']] + self::certificateFields(),
			self::AddUserCertificate => ['revision' => $revision,
				'user' => ['type' => 'string', 'required' => true, 'label' => 'Username', 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'accountName']]
				+ self::certificateFields(true),
			self::RemoveUserCertificate => ['revision' => $revision,
				'user' => ['type' => 'string', 'required' => true, 'label' => 'Username', 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'accountName'],
				'refid' => CertificateFields::reference('Certificate')],
			self::DeleteUsers => ['revision' => $revision, 'names' => self::names('Users', 'accountName')],
			self::SaveGroup => ['revision' => $revision,
				'existing' => ['type' => 'string', 'required' => true, 'label' => 'Existing group', 'minBytes' => 0, 'maxBytes' => 64],
				'name' => ['type' => 'string', 'required' => true, 'label' => 'Group name', 'minBytes' => 1, 'maxBytes' => 64, 'format' => 'accountGroupName'],
				'description' => ['type' => 'string', 'required' => true, 'label' => 'Description', 'minBytes' => 0, 'maxBytes' => 255, 'format' => 'printableLine'],
				'scope' => ['type' => 'enum', 'required' => true, 'label' => 'Scope', 'choices' => ['local', 'remote', 'system']],
				'members' => ['type' => 'list', 'required' => true, 'label' => 'Group membership', 'minItems' => 0, 'maxItems' => self::MAX_MEMBERS, 'unique' => true,
					'items' => ['type' => 'string', 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'accountName']]],
			self::DeleteGroups => ['revision' => $revision, 'names' => self::names('Groups', 'accountGroupName')],
			self::AddPrivileges => ['revision' => $revision,
				'target' => ['type' => 'enum', 'required' => true, 'label' => 'Target', 'choices' => ['user', 'group']],
				'name' => ['type' => 'string', 'required' => true, 'label' => 'Name', 'minBytes' => 1, 'maxBytes' => 64, 'format' => 'accountGroupName'],
				'privileges' => self::names('Privileges', 'privilegeId', self::MAX_PRIVILEGES)],
			self::RemovePrivilege => ['revision' => $revision,
				'target' => ['type' => 'enum', 'required' => true, 'label' => 'Target', 'choices' => ['user', 'group']],
				'name' => ['type' => 'string', 'required' => true, 'label' => 'Name', 'minBytes' => 1, 'maxBytes' => 64, 'format' => 'accountGroupName'],
				'privilege' => ['type' => 'string', 'required' => true, 'label' => 'Privilege', 'minBytes' => 1, 'maxBytes' => 128, 'format' => 'privilegeId']],
			self::ChangeOwnPassword => [
				'current' => self::secret('Current password', 1, 256),
				'new' => self::secret('New password', 1),
				'confirm' => self::secret('Confirmation', 1)],
		};
		if ($this === self::SaveGroup) {
			// The name rules differ by scope: a local group is short without spaces, a remote one may be long.
			$checks[] = ['kind' => 'formatByChoice', 'field' => 'name', 'other' => 'scope',
				'formats' => ['local' => 'accountLocalGroupName', 'remote' => 'accountGroupName', 'system' => 'accountLocalGroupName']];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($checks !== []) {
			$schema['checks'] = $checks;
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** @return array{message:string,revision?:string} */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?AccountOperations $service = null): array {
		$identity = $authorize($store->document());
		if (!$identity instanceof ApiIdentity) {
			throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		}
		try {
			if ($this === self::FleetConsent) {
				return $store->withLockedDocument(static function (DOMDocument $doc) use ($store,$authorize,$values): array {
					\FreeSense\Http\Backup\FullAdministrator::permit($doc,$authorize,'A full administrator must approve Fleet account access.');
					$files = new \FreeSense\Fleet\NodeFiles($store->directory);
					if (!hash_equals(\FreeSense\Fleet\NodeUsers::consentRevision($files,$doc),$values['revision'])) throw new DomainException('The Fleet enrollment or account permission changed.');
					\FreeSense\Fleet\NodeUsers::consent($files,$doc,$values['enabled']);
					return ['saved'=>true];
				});
			}
			$this->checkConfirmation($values, $identity);
			$caller = AccountsView::holder($store->document(), $identity);
			$service ??= AccountsView::service($store);
			$receipt = match ($this) {
				self::SaveUser => $service->saveUser($caller, $values),
				self::DeleteUsers => $service->deleteUsers($caller, $values),
				self::AddUserCertificate => $service->addUserCertificate($caller, $values),
				self::RemoveUserCertificate => $service->removeUserCertificate($caller, $values),
				self::SaveGroup => $service->saveGroup($caller, $values),
				self::DeleteGroups => $service->deleteGroups($caller, $values),
				self::AddPrivileges => $service->addPrivileges($caller, $values),
				self::RemovePrivilege => $service->removePrivilege($caller, $values),
				self::ChangeOwnPassword => $service->changeOwnPassword($caller, $values),
			};
		} catch (FormError $error) {
			throw $error;
		} catch (AccountRefused $refused) {
			throw new FormError($refused->status() === 403 ? 403 : 409, $refused->status() === 403 ? 'privilege_escalation' : 'account_protected', $refused->getMessage());
		} catch (InvalidField $error) {
			$public = preg_match(self::PUBLIC_FIELD, $error->field) === 1 ? [$error->field => $error->getMessage()] : [];
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', $public);
		} catch (\OutOfBoundsException) {
			throw new FormError(404, 'not_found', 'No such user or group.');
		} catch (InvalidArgumentException) {
			throw new FormError(422, 'invalid_fields', 'Check the submitted account details.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'apply_failed', 'The change could not be applied. The previous accounts were restored.');
		}
		$data = ['message' => (string)($receipt['message'] ?? '')];
		if (isset($receipt['revision'])) {
			$data['revision'] = (string)$receipt['revision'];
		}
		return $data;
	}

	/** Typing a password twice is a form rule; the password policy itself belongs to the service. */
	private function checkConfirmation(array $values, ApiIdentity $identity): void {
		if ($this === self::SaveUser && $values['password'] !== $values['passwordConfirm']) {
			throw new InvalidField('passwordConfirm', 'The passwords do not match.');
		}
		if ($this === self::ChangeOwnPassword) {
			if (!$identity->localAccount) {
				throw new FormError(403, 'not_local', 'This page cannot change passwords for non-local users.');
			}
			if ($values['new'] !== $values['confirm']) {
				throw new InvalidField('confirm', 'The passwords do not match.');
			}
		}
	}
}
