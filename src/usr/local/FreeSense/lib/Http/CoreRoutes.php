<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Auth\ApiPermission;

/* Routes, public files, grants and commands of the shell, shared assets, session and dashboard. */
final readonly class CoreRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/api/v1/session/sign-in' => ManagementRoute::SignIn,
			SignInRoutes::LOGIN => ManagementRoute::Login,
			SignInRoutes::LOGOUT => ManagementRoute::Logout,
			'/assets/shell/sign-in.js' => ManagementRoute::SignInScript,
			'/dashboard' => ManagementRoute::Shell,
			DashboardForm::PATH => ManagementRoute::DashboardLayout,
			LanguageView::PATH => ManagementRoute::Language,
			'/assets/shell/dashboard.js' => ManagementRoute::DashboardScript,
			'/assets/shell/notices.js' => ManagementRoute::NoticesScript,
			'/assets/shell/notices.css' => ManagementRoute::NoticesStyles,
			'/' => ManagementRoute::StatusShell,
			'/overview' => ManagementRoute::StatusShell,
			'/interfaces' => ManagementRoute::StatusShell,
			'/assets/shell/app.js' => ManagementRoute::Script,
			'/assets/shared/commands.js' => ManagementRoute::CommandsScript,
			'/assets/shared/formats.js' => ManagementRoute::FormatsScript,
			'/assets/shared/settings-form.js' => ManagementRoute::SettingsFormScript,
			'/assets/shared/diagnostic-filters.js' => ManagementRoute::DiagnosticFiltersScript,
			'/assets/shell/app.css' => ManagementRoute::Styles,
			'/assets/shell/appearance.css' => ManagementRoute::AppearanceStyles,
			'/assets/shell/early-appearance.js' => ManagementRoute::EarlyAppearanceScript,
			'/assets/third-party/bootstrap/bootstrap.min.css' => ManagementRoute::BootstrapStyles,
			'/assets/third-party/bootstrap/bootstrap.bundle.min.js' => ManagementRoute::BootstrapScript,
			'/assets/shared/bootstrap.js' => ManagementRoute::BootstrapModule,
			'/assets/shell/icons/close.svg' => ManagementRoute::IconClose,
			'/assets/shell/icons/check.svg' => ManagementRoute::IconCheck,
			'/assets/shell/icons/indeterminate.svg' => ManagementRoute::IconIndeterminate,
			'/assets/shell/icons/chevron.svg' => ManagementRoute::IconChevron,
			'/assets/shell/icons/search.svg' => ManagementRoute::IconSearch,
			'/assets/shell/icons/favicon.svg' => ManagementRoute::IconFavicon,
			'/assets/shell/theme.css' => ManagementRoute::ThemeStyles,
			'/assets/shell/fonts.css' => ManagementRoute::FontStyles,
			'/assets/third-party/fontawesome/css/all.min.css' => ManagementRoute::FontAwesomeStyles,
			'/assets/shared/icons.js' => ManagementRoute::IconsScript,
			'/assets/shared/page-parts.js' => ManagementRoute::PageParts,
			'/assets/shell/legacy-pages.js' => ManagementRoute::LegacyPages,
			'/assets/shell/page-intro.js' => ManagementRoute::PageIntro,
			'/assets/third-party/roboto/roboto-latin-300-normal.woff2' => ManagementRoute::RobotoLight,
			'/assets/third-party/roboto/roboto-latin-400-normal.woff2' => ManagementRoute::RobotoRegular,
			'/assets/third-party/roboto/roboto-latin-500-normal.woff2' => ManagementRoute::RobotoMedium,
			'/assets/third-party/roboto/roboto-latin-700-normal.woff2' => ManagementRoute::RobotoBold,
			'/assets/third-party/roboto/roboto-latin-400-italic.woff2' => ManagementRoute::RobotoItalic,
			'/assets/third-party/fontawesome/webfonts/fa-solid-900.woff2' => ManagementRoute::FontAwesomeSolid,
			'/assets/third-party/fontawesome/webfonts/fa-regular-400.woff2' => ManagementRoute::FontAwesomeRegular,
			'/assets/third-party/fontawesome/webfonts/fa-brands-400.woff2' => ManagementRoute::FontAwesomeBrands,
			'/assets/shared/ui.js' => ManagementRoute::UiScript,
			'/assets/shared/field-types.js' => ManagementRoute::FieldTypesScript,
			'/assets/shared/progress.js' => ManagementRoute::ProgressScript,
			'/assets/shared/select.js' => ManagementRoute::SelectScript,
			'/assets/shared/notify.js' => ManagementRoute::NotifyScript,
			'/assets/shared/live.js' => ManagementRoute::LiveScript,
			'/assets/shared/live-chart.js' => ManagementRoute::LiveChartScript,
			'/assets/shared/apply-changes.js' => ManagementRoute::ApplyChangesScript,
			'/assets/shared/record-list.js' => ManagementRoute::RecordListScript,
			'/assets/shared/service-actions.js' => ManagementRoute::ServiceActionsScript,
			'/assets/shared/services-widget.js' => ManagementRoute::ServicesWidgetScript,
			'/assets/shared/live-chart.css' => ManagementRoute::LiveChartStyles,
			'/assets/third-party/uplot/uPlot.esm.js' => ManagementRoute::UplotScript,
			'/assets/third-party/uplot/uPlot.min.css' => ManagementRoute::UplotStyles,
			'/assets/shell/navigation.js' => ManagementRoute::NavigationScript,
			'/assets/shared/language.js' => ManagementRoute::LanguageScript,
			'/api/v1/session' => ManagementRoute::Identity,
			'/api/v1/forms' => ManagementRoute::Forms,
			\FreeSense\System\RestApi\OpenApiDocument::PATH => ManagementRoute::OpenApi,
			ManagementRoute::LIVE_TICKET_PATH => ManagementRoute::LiveTicket,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::Shell, 'FreeSense/web/shell.html', 'text/html'],
			[ManagementRoute::StatusShell, 'FreeSense/web/shell.html', 'text/html'],
			[ManagementRoute::Script, 'www/assets/shell/app.js', 'text/javascript'],
			[ManagementRoute::DashboardScript, 'www/assets/shell/dashboard.js', 'text/javascript'],
			[ManagementRoute::NoticesScript, 'www/assets/shell/notices.js', 'text/javascript'],
			[ManagementRoute::NoticesStyles, 'www/assets/shell/notices.css', 'text/css'],
			[ManagementRoute::CommandsScript, 'www/assets/shared/commands.js', 'text/javascript'],
			[ManagementRoute::FormatsScript, 'www/assets/shared/formats.js', 'text/javascript'],
			[ManagementRoute::SettingsFormScript, 'www/assets/shared/settings-form.js', 'text/javascript'],
			[ManagementRoute::DiagnosticFiltersScript, 'www/assets/shared/diagnostic-filters.js', 'text/javascript'],
			[ManagementRoute::Styles, 'www/assets/shell/app.css', 'text/css'],
			[ManagementRoute::AppearanceStyles, 'www/assets/shell/appearance.css', 'text/css'],
			[ManagementRoute::EarlyAppearanceScript, 'www/assets/shell/early-appearance.js', 'text/javascript'],
			[ManagementRoute::BootstrapStyles, 'www/assets/third-party/bootstrap/bootstrap.min.css', 'text/css'],
			[ManagementRoute::BootstrapScript, 'www/assets/third-party/bootstrap/bootstrap.bundle.min.js', 'text/javascript'],
			[ManagementRoute::BootstrapModule, 'www/assets/shared/bootstrap.js', 'text/javascript'],
			[ManagementRoute::IconClose, 'www/assets/shell/icons/close.svg', 'image/svg+xml'],
			[ManagementRoute::IconCheck, 'www/assets/shell/icons/check.svg', 'image/svg+xml'],
			[ManagementRoute::IconIndeterminate, 'www/assets/shell/icons/indeterminate.svg', 'image/svg+xml'],
			[ManagementRoute::IconChevron, 'www/assets/shell/icons/chevron.svg', 'image/svg+xml'],
			[ManagementRoute::IconSearch, 'www/assets/shell/icons/search.svg', 'image/svg+xml'],
			[ManagementRoute::IconFavicon, 'www/assets/shell/icons/favicon.svg', 'image/svg+xml'],
			[ManagementRoute::ThemeStyles, 'www/assets/shell/theme.css', 'text/css'],
			[ManagementRoute::FontStyles, 'www/assets/shell/fonts.css', 'text/css'],
			[ManagementRoute::FontAwesomeStyles, 'www/assets/third-party/fontawesome/css/all.min.css', 'text/css'],
			[ManagementRoute::IconsScript, 'www/assets/shared/icons.js', 'text/javascript'],
			[ManagementRoute::PageParts, 'www/assets/shared/page-parts.js', 'text/javascript'],
			[ManagementRoute::LegacyPages, 'www/assets/shell/legacy-pages.js', 'text/javascript'],
			[ManagementRoute::PageIntro, 'www/assets/shell/page-intro.js', 'text/javascript'],
			[ManagementRoute::RobotoLight, 'www/assets/third-party/roboto/roboto-latin-300-normal.woff2', 'font/woff2'],
			[ManagementRoute::RobotoRegular, 'www/assets/third-party/roboto/roboto-latin-400-normal.woff2', 'font/woff2'],
			[ManagementRoute::RobotoMedium, 'www/assets/third-party/roboto/roboto-latin-500-normal.woff2', 'font/woff2'],
			[ManagementRoute::RobotoBold, 'www/assets/third-party/roboto/roboto-latin-700-normal.woff2', 'font/woff2'],
			[ManagementRoute::RobotoItalic, 'www/assets/third-party/roboto/roboto-latin-400-italic.woff2', 'font/woff2'],
			[ManagementRoute::FontAwesomeSolid, 'www/assets/third-party/fontawesome/webfonts/fa-solid-900.woff2', 'font/woff2'],
			[ManagementRoute::FontAwesomeRegular, 'www/assets/third-party/fontawesome/webfonts/fa-regular-400.woff2', 'font/woff2'],
			[ManagementRoute::FontAwesomeBrands, 'www/assets/third-party/fontawesome/webfonts/fa-brands-400.woff2', 'font/woff2'],
			[ManagementRoute::UiScript, 'www/assets/shared/ui.js', 'text/javascript'],
			[ManagementRoute::FieldTypesScript, 'www/assets/shared/field-types.js', 'text/javascript'],
			[ManagementRoute::ProgressScript, 'www/assets/shared/progress.js', 'text/javascript'],
			[ManagementRoute::SelectScript, 'www/assets/shared/select.js', 'text/javascript'],
			[ManagementRoute::NotifyScript, 'www/assets/shared/notify.js', 'text/javascript'],
			[ManagementRoute::LiveScript, 'www/assets/shared/live.js', 'text/javascript'],
			[ManagementRoute::LiveChartScript, 'www/assets/shared/live-chart.js', 'text/javascript'],
			[ManagementRoute::ApplyChangesScript, 'www/assets/shared/apply-changes.js', 'text/javascript'],
			[ManagementRoute::RecordListScript, 'www/assets/shared/record-list.js', 'text/javascript'],
			[ManagementRoute::ServiceActionsScript, 'www/assets/shared/service-actions.js', 'text/javascript'],
			[ManagementRoute::ServicesWidgetScript, 'www/assets/shared/services-widget.js', 'text/javascript'],
			[ManagementRoute::LiveChartStyles, 'www/assets/shared/live-chart.css', 'text/css'],
			[ManagementRoute::UplotScript, 'www/assets/third-party/uplot/uPlot.esm.js', 'text/javascript'],
			[ManagementRoute::UplotStyles, 'www/assets/third-party/uplot/uPlot.min.css', 'text/css'],
			[ManagementRoute::NavigationScript, 'www/assets/shell/navigation.js', 'text/javascript'],
			[ManagementRoute::LanguageScript, 'www/assets/shared/language.js', 'text/javascript'],
			[ManagementRoute::SignInScript, 'www/assets/shell/sign-in.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[null, ManagementRoute::Language, ManagementRoute::CatalogData,ManagementRoute::CatalogAsset, ManagementRoute::DashboardLayout, ManagementRoute::DashboardScript,
				ManagementRoute::NoticesScript, ManagementRoute::NoticesStyles, ManagementRoute::SignIn, ManagementRoute::Login,
				ManagementRoute::Logout, ManagementRoute::SignInScript, ManagementRoute::Identity, ManagementRoute::Shell,
				ManagementRoute::StatusShell, ManagementRoute::Styles, ManagementRoute::AppearanceStyles, ManagementRoute::EarlyAppearanceScript,
				ManagementRoute::BootstrapStyles, ManagementRoute::BootstrapScript, ManagementRoute::BootstrapModule, ManagementRoute::IconClose,
				ManagementRoute::IconCheck, ManagementRoute::IconIndeterminate, ManagementRoute::IconChevron, ManagementRoute::IconSearch, ManagementRoute::IconFavicon, ManagementRoute::ThemeStyles,
				ManagementRoute::FontStyles, ManagementRoute::FontAwesomeStyles, ManagementRoute::IconsScript, ManagementRoute::PageParts,
				ManagementRoute::LegacyPages, ManagementRoute::PageIntro, ManagementRoute::RobotoLight, ManagementRoute::RobotoRegular, ManagementRoute::RobotoMedium,
				ManagementRoute::RobotoBold, ManagementRoute::RobotoItalic, ManagementRoute::FontAwesomeSolid, ManagementRoute::FontAwesomeRegular,
				ManagementRoute::FontAwesomeBrands, ManagementRoute::UiScript, ManagementRoute::FieldTypesScript, ManagementRoute::ProgressScript,
				ManagementRoute::SelectScript, ManagementRoute::NotifyScript, ManagementRoute::LiveScript, ManagementRoute::LiveChartScript,
				ManagementRoute::ApplyChangesScript, ManagementRoute::RecordListScript, ManagementRoute::ServiceActionsScript, ManagementRoute::ServicesWidgetScript, ManagementRoute::UplotScript, ManagementRoute::UplotStyles, ManagementRoute::LiveChartStyles,
				ManagementRoute::NavigationScript, ManagementRoute::LanguageScript, ManagementRoute::Script,
				ManagementRoute::CommandsScript, ManagementRoute::FormatsScript, ManagementRoute::Forms, ManagementRoute::OpenApi, ManagementRoute::PackageDownload,
				ManagementRoute::SettingsFormScript, ManagementRoute::DiagnosticFiltersScript],
			[ApiPermission::Interfaces, ManagementRoute::LiveTicket],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...DashboardForm::cases(), ...ApplyChangesForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
