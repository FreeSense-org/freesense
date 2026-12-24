<?php
/*
 * A release candidate (/etc/version "1.2.0-RC1") must keep its update
 * channels: pkg_list_repos() hides every channel when the installed version
 * is not understood.
 */

$source = (string)file_get_contents(__DIR__ . '/../src/etc/inc/pkg-utils.inc');
foreach (array('pkg_release_version_parts', 'pkg_repo_version_is_selectable') as $name) {
	if (!preg_match('/^function ' . $name . '\(.*?^}/ms', $source, $match)) {
		fwrite(STDERR, "missing {$name}\n");
		exit(1);
	}
	eval($match[0]);
}

$failed = 0;
function check($ok, $what) {
	global $failed;
	if (!$ok) {
		$failed++;
		fwrite(STDERR, "FAIL: {$what}\n");
	}
}

foreach (array('1.2.0', '1.2.0-RELEASE', '1.2.0-DEVELOPMENT', '1.2.0-RC1', "1.2.0-RC12\n") as $version) {
	check(pkg_release_version_parts($version) === array(1, 2, 0), 'understood: ' . trim($version));
}
foreach (array('1.2.0-RC', '1.2.0-RC0', '1.2.0-RC1x', '1.2.0-BETA1', '1.2', '') as $version) {
	check(pkg_release_version_parts($version) === false, "refused: {$version}");
}
check(pkg_repo_version_is_selectable('1.2.0', '1.2.0-RC1'), 'a candidate sees its own and the final release');
check(pkg_repo_version_is_selectable('1.2.0', '1.1.21-RELEASE'), 'Stable 1.1 can choose the candidate');
check(!pkg_repo_version_is_selectable('1.1.21', '1.2.0-RC1'), 'a candidate cannot go back to 1.1');

if ($failed > 0) {
	exit(1);
}
echo "Release candidate version checks passed\n";
