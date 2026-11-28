<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/**
 * What the User Manager WebUI needs (implemented by AccountService; a test double implements it too).
 * Every write names the revision it was based on and is refused with DomainException when it is stale.
 * Field errors are Validation\InvalidField (the input key); a rule of AccountGuard is AccountRefused (status 403|409);
 * a failed OS or configuration step restores both and throws RuntimeException.
 * Every method checks the caller's page grant and the user-config-readonly rule (writes) itself.
 * No method ever returns a password or a hash.
 */
interface AccountOperations {
	/** @return array{revision:string,users:list<array<string,mixed>>} */
	public function users(PrivilegeHolder $caller): array;

	/** @throws \OutOfBoundsException for an unknown user. */
	public function user(PrivilegeHolder $caller, string $name): array;

	/** @return array{revision:string,groups:list<array<string,mixed>>} */
	public function groups(PrivilegeHolder $caller): array;

	/** @throws \OutOfBoundsException for an unknown group. */
	public function group(PrivilegeHolder $caller, string $name): array;

	/** @return list<array{id:string,label:string,description:string,warning?:string,held:bool}> */
	public function privileges(PrivilegeHolder $caller): array;

	/** @return array{message:string,revision:string} */
	public function saveUser(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function addUserCertificate(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function removeUserCertificate(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function deleteUsers(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function saveGroup(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function deleteGroups(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function addPrivileges(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function removePrivilege(PrivilegeHolder $caller, array $input): array;

	/** @return array{message:string,revision:string} */
	public function changeOwnPassword(PrivilegeHolder $caller, array $input): array;
}
