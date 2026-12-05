<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Accounts pages. */
final readonly class AccountsRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/assets/shell/account-appearance.js' => ManagementRoute::AppearanceScript,
			'/assets/shell/account-security.js' => ManagementRoute::PersonalKeysScript,
			'/account/profile' => ManagementRoute::Shell,
			'/account/appearance' => ManagementRoute::Shell,
			'/account/preferences' => ManagementRoute::Shell,
			'/account/security' => ManagementRoute::Shell,
			PersonalApiKeysForm::PATH => ManagementRoute::PersonalKeys,
			OwnSessionForm::PATH => ManagementRoute::OwnSessions,
			ApiKeyForm::ALL_PAGE => ManagementRoute::Shell,
			ApiKeyForm::MY_PAGE => ManagementRoute::Shell,
			ApiKeyForm::ALL_PATH => ManagementRoute::AllKeyInventory,
			CreatePersonalKeyForm::RECIPIENTS => ManagementRoute::KeyRecipients,
			ApiKeyForm::MY_PATH => ManagementRoute::MyKeyInventory,
			'/assets/system/api-keys.js' => ManagementRoute::KeyInventoryScript,
			'/assets/system/create-api-key.js' => ManagementRoute::IssueKeyScript,
			ProfileForm::PATH => ManagementRoute::Profile,
			AppearanceForm::PATH => ManagementRoute::Appearance,
			AccountsForm::PAGE => ManagementRoute::Shell,
			AccountsForm::PAGE . '/groups' => ManagementRoute::Shell,
			AccountsForm::PAGE . '/password' => ManagementRoute::Shell,
			TwoFactorView::PATH => ManagementRoute::TwoFactorAccount,
			'/assets/shell/account-two-factor.js' => ManagementRoute::TwoFactorAccountScript,
			'/assets/shell/two-factor-enrolment.js' => ManagementRoute::TwoFactorEnrolmentScript,
			'/assets/shared/qr-code.js' => ManagementRoute::QrCodeScript,
			AccountsView::USERS => ManagementRoute::AccountUsers,
			AccountsView::USER => ManagementRoute::AccountUser,
			AccountsView::GROUPS => ManagementRoute::AccountGroups,
			AccountsView::GROUP => ManagementRoute::AccountGroup,
			AccountsView::PRIVILEGES => ManagementRoute::AccountPrivileges,
			'/assets/system/user-manager.js' => ManagementRoute::AccountsScript,
			'/assets/system/user-manager.css' => ManagementRoute::AccountsStyles,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::AccountsScript, 'www/assets/system/user-manager.js', 'text/javascript'],
			[ManagementRoute::TwoFactorAccountScript, 'www/assets/shell/account-two-factor.js', 'text/javascript'],
			[ManagementRoute::TwoFactorEnrolmentScript, 'www/assets/shell/two-factor-enrolment.js', 'text/javascript'],
			[ManagementRoute::QrCodeScript, 'www/assets/shared/qr-code.js', 'text/javascript'],
			[ManagementRoute::AccountsStyles, 'www/assets/system/user-manager.css', 'text/css'],
			[ManagementRoute::AppearanceScript, 'www/assets/shell/account-appearance.js', 'text/javascript'],
			[ManagementRoute::IssueKeyScript, 'www/assets/system/create-api-key.js','text/javascript'],
			[ManagementRoute::KeyInventoryScript, 'www/assets/system/api-keys.js','text/javascript'],
			[ManagementRoute::PersonalKeysScript, 'www/assets/shell/account-security.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::OwnApiKeys, ManagementRoute::PersonalKeys, ManagementRoute::OwnSessions, ManagementRoute::MyKeyInventory],
			[ApiPermission::AllApiKeys, ManagementRoute::AllKeyInventory],
			[ApiPermission::CreateAdminApiKey, ManagementRoute::KeyRecipients],
			[null, ManagementRoute::KeyInventoryScript, ManagementRoute::IssueKeyScript, ManagementRoute::PersonalKeysScript, ManagementRoute::Profile,
				ManagementRoute::AccountsScript, ManagementRoute::AccountsStyles, ManagementRoute::Appearance, ManagementRoute::AppearanceScript,
				ManagementRoute::TwoFactorAccountScript, ManagementRoute::TwoFactorEnrolmentScript, ManagementRoute::QrCodeScript],
			[ApiPermission::OwnTwoFactor, ManagementRoute::TwoFactorAccount],
			[ApiPermission::UserManager, ManagementRoute::AccountUsers, ManagementRoute::AccountUser],
			[ApiPermission::GroupManager, ManagementRoute::AccountGroups, ManagementRoute::AccountGroup],
			[ApiPermission::UserPrivileges, ManagementRoute::AccountPrivileges],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			ProfileForm::OPERATION => new ProfileForm(),
			AppearanceForm::OPERATION => new AppearanceForm(),
			CreatePersonalKeyForm::COMMAND => new CreatePersonalKeyForm(),
			CreatePersonalKeyForm::ADMIN => new CreatePersonalKeyForm(true),
			'revokeSystemApiKey' => new ApiKeyForm(true),
			'revokeMyApiKey' => new ApiKeyForm(false),
			'bulkRevokeSystemApiKeys' => new ApiKeyBulkForm(true, ApiKeyBulkForm::REVOKE),
			'bulkDeleteSystemApiKeys' => new ApiKeyBulkForm(true, ApiKeyBulkForm::DELETE),
			'bulkRevokeMyApiKeys' => new ApiKeyBulkForm(false, ApiKeyBulkForm::REVOKE),
			'bulkDeleteMyApiKeys' => new ApiKeyBulkForm(false, ApiKeyBulkForm::DELETE),
			PersonalApiKeysForm::OPERATION => new PersonalApiKeysForm(),
			OwnSessionForm::OPERATION => new OwnSessionForm(),
		];
		foreach ([...AccountsForm::cases(), ...AuthServerForm::cases(), ...AuthSettingsForm::cases(), ...TwoFactorForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
