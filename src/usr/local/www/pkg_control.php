<?php
##|+PRIV
##|*IDENT=page-system-packagemanager-installed
##|*NAME=System: Package Manager: Installed
##|*DESCR=Allow access to installed package controls.
##|*MATCH=pkg_control.php*
##|-PRIV

require_once('guiconfig.inc');
require_once('pkg-utils.inc');
require_once('package_catalog.inc');
require_once('service-utils.inc');

$shortname = (string)($_REQUEST['pkg'] ?? '');
if (!preg_match('/^[A-Za-z0-9_.+-]{1,96}$/D', $shortname)) {
	header('Location: /pkg_mgr_installed.php');
	exit;
}

$full_name = g_get('pkg_prefix') . $shortname;
$packages = get_pkg_info([$full_name], true, true);
if (empty($packages)) {
	header('Location: /pkg_mgr_installed.php');
	exit;
}
$package = reset($packages);
$meta = freesense_package_catalog_entry($shortname);
$input_errors = [];
$savemsg = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['service'], $_POST['action'])) {
	$service = (string)$_POST['service'];
	$action = (string)$_POST['action'];
	if (!in_array($service, $meta['services'], true) || !in_array($action, ['start', 'stop', 'restart'], true)) {
		$input_errors[] = gettext('Invalid package service action.');
	} else {
		$extras = ['notifies' => false];
		switch ($action) {
			case 'start': $result = service_control_start($service, $extras); break;
			case 'stop': $result = service_control_stop($service, $extras); break;
			default: $result = service_control_restart($service, $extras); break;
		}
		$savemsg = strip_tags((string)$result);
	}
}

$pgtitle = [gettext('System'), gettext('Package Manager'), $meta['display_name']];
$pglinks = ['', '/pkg_mgr_installed.php', '@self'];
if (!empty($meta['configure_path'])) {
	fs_page_action(gettext('Open configuration'), $meta['configure_path'], 'fa-sliders');
}
include('head.inc');
if ($input_errors) {
	print_input_errors($input_errors);
}
if ($savemsg) {
	print_info_box(htmlspecialchars($savemsg), 'info');
}

fs_summary_card([
	'icon' => 'fa-cube',
	'title' => $meta['display_name'],
	'subtitle' => $package['desc'],
	'label' => gettext('Package summary'),
	'facts' => [
		[gettext('Integration version'), $package['installed_version'] ?? $package['version'] ?? '', 'mono' => true, 'empty' => gettext('Unknown')],
		[gettext('Category'), $meta['category'], 'chips' => [ucfirst($meta['resource_profile'])]],
		[gettext('Support'), ucfirst($meta['support']), 'note' => gettext('Last tested') . ': ' . $meta['last_tested_release']],
		[gettext('Security capabilities'), '', 'empty' => gettext('No elevated capabilities declared.'),
		    'chips' => array_map(fn($capability) => str_replace('-', ' ', $capability), $meta['capabilities'] ?: [])],
	],
]);
?>
<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Services')?></h2></div>
	<div class="panel-body table-responsive">
		<table class="table table-hover">
			<thead>
				<tr>
					<th class="fs-col-status"><?=gettext('Status')?></th>
					<th><?=gettext('Service')?></th>
					<th class="fs-col-actions"><span class="visually-hidden"><?=gettext('Actions')?></span></th>
				</tr>
			</thead>
			<tbody>
<?php foreach ($meta['services'] ?: [] as $service):
	$running = is_service_running($service);
?>
				<tr>
					<td><?=$running ? fs_badge('up', gettext('Running')) : fs_badge('down', gettext('Stopped'))?></td>
					<td class="fs-mono"><?=htmlspecialchars($service)?></td>
					<td class="fs-col-actions">
						<form method="post" class="fs-actions">
							<input type="hidden" name="service" value="<?=htmlspecialchars($service)?>">
<?php	foreach ($running ? ['restart' => ['fa-solid fa-arrow-rotate-right', gettext('Restart %s')], 'stop' => ['fa-regular fa-circle-stop', gettext('Stop %s')]] :
	    ['start' => ['fa-solid fa-play', gettext('Start %s')]] as $action => list($icon, $label)): ?>
							<button<?=fs_attrs(['type' => 'submit', 'class' => 'fs-action', 'name' => 'action', 'value' => $action,
							    'title' => sprintf($label, $service), 'aria-label' => sprintf($label, $service),
							    'data-fs-confirm' => ($action === 'stop') ? sprintf(gettext('Stop %s?'), $service) : null,
							    'data-fs-confirm-action' => ($action === 'stop') ? gettext('Stop') : null])?>><i class="<?=$icon?>" aria-hidden="true"></i></button>
<?php	endforeach; ?>
						</form>
					</td>
				</tr>
<?php endforeach; ?>
<?php if (empty($meta['services'])) {
	fs_empty_row(3, gettext('This integration does not own a background service.'));
} ?>
			</tbody>
		</table>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext('Runtime dependencies')?></h2></div>
	<div class="content">
<?php if (!empty($package['deps'])): ?>
		<div class="fs-chips">
<?php	foreach ($package['deps'] as $dependency): ?>
			<span class="fs-chip fs-chip--mono"><?=htmlspecialchars(basename($dependency['origin']) . ' ' . $dependency['version'])?></span>
<?php	endforeach; ?>
		</div>
<?php else: ?>
		<span class="fs-muted"><?=gettext('No external runtime dependencies.')?></span>
<?php endif; ?>
	</div>
</div>
<?php include('foot.inc'); ?>
