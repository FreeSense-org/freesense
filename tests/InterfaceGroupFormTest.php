<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\InterfaceGroupForm;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Network\Interfaces\InterfaceGroupService;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__.'/FakeSystemFacts.php';
function checkGroup(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
$write = ['interfaces.groups:write'];
$list = ['page-interfaces-groups'];
$editor = ['page-interfaces-groups-edit'];
checkGroup(ApiPermission::InterfaceGroups->permits($list, $write) && ApiPermission::RemoveInterfaceGroup->permits($list, $write)
	&& !ApiPermission::EditInterfaceGroup->permits($list, $write) && !ApiPermission::InterfaceGroupEditor->permits($list, $write),
	'List users must not edit saved settings.');
checkGroup(ApiPermission::InterfaceGroupEditor->permits($editor, $write) && ApiPermission::EditInterfaceGroup->permits($editor, $write)
	&& !ApiPermission::InterfaceGroups->permits($editor, $write) && !ApiPermission::RemoveInterfaceGroup->permits($editor, $write),
	'Editor users must not enumerate or delete.');
checkGroup(!ApiPermission::RemoveInterfaceGroup->permits($list, $write, true)
	&& !ApiPermission::EditInterfaceGroup->permits($editor, ['interfaces.groups:read']),
	'Read-only credentials must not mutate groups.');
checkGroup(ManagementRoute::resolve(InterfaceGroupForm::PATH . '/edit') === ManagementRoute::InterfaceGroupEditor
	&& ManagementRoute::resolve(InterfaceGroupForm::PATH . '/edit/1234') === null, 'Editor route accepted an invalid identifier.');
foreach ([['has space'], [1], 'bad', ['UPPER'], array_fill(0, 257, 'example')] as $reserved) {
	try {
		ScalarInput::validateDescriptor(['type'=>'string','maxBytes'=>15,'reserved'=>$reserved]);
		throw new RuntimeException('Invalid reserved names were registered.');
	} catch (InvalidArgumentException) {}
}
$dir = sys_get_temp_dir() . '/group-editor-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan><opt1><enable/><if>em1</if></opt1></interfaces></freesense>');
	$draft = ['revision'=>InterfaceGroups::snapshot($store->document())['revision'], 'name'=>'Office', 'description'=>'', 'members'=>['lan']];
	$before = $store->read();
	try {
		InterfaceGroupForm::Create->execute($store, $draft, static function (DOMDocument $doc): void {
			throw new FormError(403, 'forbidden', 'The grant was withdrawn.');
		});
		throw new RuntimeException('The locked authorization callback was skipped.');
	} catch (FormError $error) {
		checkGroup($error->status === 403 && $store->read() === $before, 'Revocation changed the configuration.');
	}
	// Exercise a native observation failure in private state on every host, without touching OS groups.
	$service = new InterfaceGroupService(new PrivateServiceState($dir . '/native'), static fn () => new CommandOutput(1, ''), new FakeSystemFacts());
	$receipt = InterfaceGroupForm::Create->execute($store, $draft, static fn () => true, $service);
	checkGroup(array_keys($receipt) === ['revision','id','membership'] && $receipt['membership'] === 'pending',
		'Editor mutation must report pending membership without disclosing the catalog.');
	$read = InterfaceGroupForm::listing($store->document())->packet()['body']['data'];
	checkGroup((array)$read['availableRoles'] === ['lan'=>'em0'], 'The listing exposed unrelated device identifiers.');
	$read = InterfaceGroupForm::editor($store->document(), InterfaceGroupForm::PATH . '/edit')->packet()['body']['data'];
	checkGroup($read['group'] === null && !isset($read['groups']) && (array)$read['availableRoles'] === ['lan'=>'em0','opt1'=>'em1'],
		'An editor must see member choices without the group collection.');
	echo "Interface group grants, protected projections, stable routes and locked reauthorization passed.\n";
} finally {
	foreach (glob("$dir/native/*") as $path) { unlink($path); }
	if (is_dir("$dir/native")) { rmdir("$dir/native"); }
	foreach (glob("$dir/*") as $path) {
		unlink($path);
	}
	rmdir($dir);
}
