<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\NodeChangePause;
use FreeSense\Fleet\NodeFiles;
use FreeSense\Http\Backup\FullAdministrator;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;

enum FleetChangeForm: string implements SystemCommand {
	case Suspend='suspendFleetChanges';
	case Resume='resumeFleetChanges';

	public function path(): string { return '/api/v1/system/central-management/'.($this===self::Suspend?'suspend':'resume'); }
	public function permission(): ApiPermission { return ApiPermission::EditAdminAccess; }
	public static function allowed(DOMDocument $doc,?ApiIdentity $actor): bool {
		return $actor!==null && $actor->localAccount && FullAdministrator::allows($doc,$actor);
	}

	public function schema(?DOMDocument $document=null): array {
		$fields=['revision'=>['type'=>'revision','required'=>true]];
		if ($this===self::Suspend) {
			$fields += ['hours'=>['type'=>'integer','min'=>1,'max'=>24,'label'=>'Duration in hours','required'=>true],
				'reason'=>['type'=>'string','format'=>'printableLine','minBytes'=>3,'maxBytes'=>200,'label'=>'Local reason','required'=>true]];
		}
		$schema=['method'=>'PUT','path'=>$this->path(),'encoding'=>'json','fields'=>$fields,
			'confirmation'=>$this===self::Suspend?'Suspend controller changes for the selected duration?':'Resume controller changes now?'];
		return $schema+['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store,array $values,callable $authorize): array {
		try {
			return $store->withLockedDocument(function(DOMDocument $doc) use ($store,$values,$authorize): array {
				$actor=$authorize($doc);
				if (!$actor instanceof ApiIdentity || !self::allowed($doc,$actor)) throw new FormError(403,'forbidden','A local full administrator is required.');
				return NodeChangePause::change(new NodeFiles($store->directory),$doc,$values['revision'],$actor->username,
					$this===self::Suspend ? $values['hours'] : null,$values['reason'] ?? '');
			});
		} catch (InvalidField $error) { throw FormError::validation($error,$this->schema()['fields'],'Review the suspension settings.'); }
		catch (DomainException $error) { throw new FormError(409,'revision_conflict',$error->getMessage()); }
		catch (FormError $error) { throw $error; }
		catch (\RuntimeException) { throw new FormError(503,'unavailable','The local suspension could not be saved.'); }
	}
}
