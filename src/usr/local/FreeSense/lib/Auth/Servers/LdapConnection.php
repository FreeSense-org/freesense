<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** One open directory connection. */
interface LdapConnection {
	/** A null name binds anonymously. Returns false when the directory refuses the credentials. */
	public function bind(?string $dn, ?string $password): bool;

	/**
	 * @param list<string> $attributes
	 * @param string $scope base, one or subtree
	 * @return list<array{dn:string,attributes:array<string,list<string>>}> attribute names are lower case
	 * @throws LdapFailure
	 */
	public function search(string $base, string $filter, array $attributes, string $scope, int $limit): array;

	public function close(): void;
}
