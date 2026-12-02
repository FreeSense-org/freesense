<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\AccountOperations;
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Auth\Accounts\AccountRefused;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\PrivilegeHolder;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\ProgramAvailability;

/** The User Manager reads and the caller identity for the writes. The route has already authorized the page grant. */
final class AccountsView {
	public const string USERS = AccountsForm::PATH . '/users';
	public const string USER = AccountsForm::PATH . '/users/detail';
	public const string GROUPS = AccountsForm::PATH . '/groups';
	public const string GROUP = AccountsForm::PATH . '/groups/detail';
	public const string PRIVILEGES = AccountsForm::PATH . '/privileges';
	public const array PAGES = [AccountsForm::PAGE, AccountsForm::PAGE . '/groups', AccountsForm::PAGE . '/password'];
	/** Keys a read must never carry, whatever the service returns. */
	private const array SECRET_KEYS = ['password', 'hash', 'bcrypt-hash', 'passwordHash', 'secret'];

	public static function service(ConfigurationStore $store): AccountOperations {
		return new AccountService($store, new AccountOs());
	}

	/** The authenticated owner of the key as the service sees them. A restricted or delegated key never counts as UID 0. */
	public static function holder(DOMDocument $document, ApiIdentity $identity): PrivilegeHolder {
		$owner = LocalPrivileges::resolve(new DOMXPath($document), $identity->username, time());
		return $identity->holder($owner?->uid);
	}

	/** @param array<string,mixed> $users @return array<string,mixed> */
	private static function withMissingShells(array $users): array {
		$users['missingPrograms'] = (new ProgramAvailability())->missing($users['shellPrograms']);
		unset($users['shellPrograms']);
		return $users;
	}

	public static function read(ManagementRoute $route, array $query, AccountOperations $service, PrivilegeHolder $caller): ManagementResponse {
		try {
			$data = match ($route) {
				// The copy-files and tunnel shells need their packages; the Users tab says so when an account uses one.
				ManagementRoute::AccountUsers => self::withMissingShells($service->users($caller)),
				ManagementRoute::AccountGroups => $service->groups($caller),
				ManagementRoute::AccountPrivileges => ['privileges' => $service->privileges($caller)],
				ManagementRoute::AccountUser => $service->user($caller, $query['name']),
				ManagementRoute::AccountGroup => $service->group($caller, $query['name']),
				default => throw new \LogicException('Not a User Manager read.'),
			};
			return new ManagementResponse(200, ['data' => self::scrub($data)]);
		} catch (AccountRefused $refused) {
			return ManagementResponse::error($refused->status() === 403 ? 403 : 409, 'account_refused', $refused->getMessage());
		} catch (\OutOfBoundsException | \InvalidArgumentException) {
			return ManagementResponse::error(404, 'not_found', 'No such user or group.');
		} catch (\RuntimeException) {
			return ManagementResponse::error(503, 'accounts_unavailable', 'The accounts could not be read. Try again.');
		}
	}

	private static function scrub(array $data): array {
		foreach ($data as $key => $value) {
			if (is_string($key) && in_array($key, self::SECRET_KEYS, true)) {
				unset($data[$key]);
			} elseif (is_array($value)) {
				$data[$key] = self::scrub($value);
			}
		}
		return $data;
	}
}
