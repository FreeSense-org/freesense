<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Http\Packages\PackageRegistration;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Web\{DashboardLayout,PackageWidget};

enum DashboardForm: string implements SystemCommand {
	case Save = 'saveDashboardLayout';
	case Reset = 'resetDashboardLayout';
	public const string PATH = '/api/v1/dashboard/layout';

	public function path(): string { return self::PATH . ($this === self::Reset ? '/reset' : ''); }
	public function permission(): ApiPermission { return ApiPermission::EditOwnDashboard; }

	public function schema(?DOMDocument $document = null,array $packageWidgets=[]): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]];
		if ($this === self::Save) {
			$members = [
				'id'=>['type'=>'string','maxBytes'=>32,'format'=>'identifier128','required'=>true],
				'type'=>['type'=>'enum','choices'=>array_keys(DashboardLayout::CATALOGUE + $packageWidgets),'required'=>true],
				'size'=>['type'=>'enum','choices'=>['sm','md','lg','xl','full'],'required'=>true],
				'collapsed'=>['type'=>'boolean','required'=>true],
				'refresh'=>['type'=>'integer','min'=>0,'max'=>max(DashboardLayout::REFRESH),'required'=>false],
			];
			$checks = [];
			// Each widget's settings come from the catalogue; a setting is allowed only on the widget that owns it.
			foreach (DashboardLayout::settingOwners() as $key=>$owner) {
				$setting = DashboardLayout::CATALOGUE[$owner]['settings'][$key];
				$members[$key] = match ($setting['kind']) {
					'bool' => ['type'=>'boolean','required'=>false],
					'enum' => ['type'=>'enum','choices'=>array_column($setting['choices'],0),'required'=>false],
					'name' => ['type'=>'string','minBytes'=>0,'maxBytes'=>32,'required'=>false],
					'names' => ['type'=>'string','minBytes'=>0,'maxBytes'=>$setting['max']*33,'required'=>false],
				};
				$checks[] = ['kind'=>'allowedWhen','field'=>$key,'other'=>'type','equals'=>$owner];
			}
			$fields['widgets'] = ['type'=>'list','minItems'=>0,'maxItems'=>DashboardLayout::LIMIT,'required'=>true,
				'items'=>['type'=>'record','fields'=>$members,'checks'=>$checks]];
		}
		$schema = ['method'=>'PUT','path'=>$this->path(),'encoding'=>'json','fields'=>$fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store,array $values,callable $authorize,?string $prefix=null): array {
		try {
			return $store->withLockedDocument(function(DOMDocument $doc) use($store,$values,$authorize,$prefix): array {
				$identity=$authorize($doc);
				$widgets=$prefix===null ? [] : PackageWidget::visible(PackageRegistration::installed($prefix),$identity);
				$layout = new DashboardLayout($store->directory,$identity,$widgets);
				return $layout->change($values['revision'],$this === self::Reset ? null : $values['widgets']);
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (\InvalidArgumentException $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the dashboard layout.');
		}
	}
}

