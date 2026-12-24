<?php
/*
 * install_package_xml(): what the firewall needs from a package (its rule
 * function) must survive a package whose own setup reads config.xml again.
 */
$source = (string)file_get_contents(__DIR__ . '/../src/etc/inc/pkg-utils.inc');
$config = array('installedpackages' => array('package' => array(array('name' => 'other'), array('name' => 'demo'))));

function config_get_path($path, $default = null) {
	global $config;
	$at = $config;
	foreach (explode('/', $path) as $key) {
		if (!is_array($at) || !array_key_exists($key, $at)) {
			return $default;
		}
		$at = $at[$key];
	}
	return $at;
}
function config_set_path($path, $value) {
	global $config;
	$at = &$config;
	foreach (explode('/', $path) as $key) {
		$at = &$at[$key];
	}
	$at = $value;
}
function get_package_id($name) {
	$id = array_search($name, array_column(config_get_path('installedpackages/package'), 'name'), true);
	return ($id === false) ? -1 : $id;
}
function freesense_package_restore_xml_path($name) {
	return "installedpackages/{$name}";
}
function check($ok, $what) {
	if (!$ok) {
		fwrite(STDERR, "FAIL: {$what}\n");
		exit(1);
	}
}
check(preg_match('/^function pkg_entry_set_hooks\(.*?^}/ms', $source, $match) === 1, 'pkg_entry_set_hooks() exists');
eval($match[0]);

$xml = array('name' => 'demo', 'filter_rules_needed' => 'demo_rules');
$disk = $config;
check(pkg_entry_set_hooks('demo', $xml) === true, 'a missing hook is set');
check(config_get_path('installedpackages/package/1/filter_rule_function') === 'demo_rules' &&
    config_get_path('installedpackages/package/1/restore_config_paths') === 'installedpackages/demo', 'both notes are in the entry');
check(pkg_entry_set_hooks('demo', $xml) === false, 'nothing to do the second time');
$config = $disk;	/* the package read config.xml again */
check(pkg_entry_set_hooks('demo', $xml) === true && config_get_path('installedpackages/package/0') === array('name' => 'other'), 'set again after a re-read');
check(pkg_entry_set_hooks('demo', array('name' => 'demo')) === false && pkg_entry_set_hooks('gone', $xml) === false, 'no hook, no package');

$install = substr($source, strpos($source, 'function install_package_xml('));
$commands = strpos($install, "custom_php_resync_config_command'] <> \"\"");
$again = strpos($install, '$rules_hook_lost = pkg_entry_set_hooks(');
$saved = strpos($install, "\twrite_config(\$changedesc);\n\t/* rules built meanwhile");
check($commands !== false && $again > $commands && $saved > $again, 'the hooks are set after the commands and before the final save');
echo "Package rule hook checks passed\n";
