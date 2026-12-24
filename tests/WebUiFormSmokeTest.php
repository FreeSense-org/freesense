<?php
/*
 * WebUiFormSmokeTest.php
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2026 The FreeSense Project
 * Licensed under the Apache License, Version 2.0.
 *
 * The Form classes (src/usr/local/www/classes): every field has a name for
 * screen readers, and the action bar ends with the primary button while
 * Enter still presses it.
 */

error_reporting(E_ALL);
set_error_handler(function ($no, $msg, $file, $line) {
	fwrite(STDERR, "FAIL: PHP notice: {$msg} at {$file}:{$line}\n");
	exit(1);
});

if (!function_exists('gettext')) {
	function gettext($s) {
		return $s;
	}
}

function check($condition, $message) {
	if (!$condition) {
		fwrite(STDERR, "FAIL: {$message}\n");
		exit(1);
	}
}

$root = dirname(__DIR__);
define('COLLAPSIBLE', 0x08);
define('SEC_CLOSED', 0x04);
define('SEC_OPEN', 0x00);
define('DMYPWD', '********');
$_SERVER['REQUEST_URI'] = '/x_edit.php';
$user_settings = array('webgui' => array('webguileftcolumnhyper' => false));

spl_autoload_register(function ($class) use ($root) {
	$file = $root . '/src/usr/local/www/classes/' . str_replace('_', '/', $class) . '.class.php';
	if (is_file($file)) {
		require $file;
	}
});
require $root . '/src/usr/local/www/includes/fs_ui.inc';

/* The rendered form as a DOM, for lookups by id. */
function dom($html) {
	$d = new DOMDocument();
	libxml_use_internal_errors(true);
	$d->loadHTML('<?xml encoding="utf-8"?><body>' . $html . '</body>');
	return new DOMXPath($d);
}

/* The accessible name a field gets from its attributes. */
function name_of(DOMXPath $x, $id) {
	$el = $x->query("//*[@id='{$id}']")->item(0);
	check($el !== null, "field {$id} is rendered");
	if ($el->getAttribute('aria-label') !== '') {
		return $el->getAttribute('aria-label');
	}
	$ref = $x->query("//*[@id='" . $el->getAttribute('aria-labelledby') . "']")->item(0);
	return $ref ? trim($ref->textContent) : '';
}

function bar_buttons(DOMXPath $x) {
	$out = array();
	foreach ($x->query("//*[contains(@class,'fs-actionbar')]/*[not(contains(@class,'visually-hidden'))]") as $b) {
		$out[] = trim($b->textContent) ?: $b->getAttribute('value');
	}
	return $out;
}

/* ---------------------------------------------------------- names and help */

$build = function () {
	$form = new Form();
	$s = new Form_Section('General');
	$s->addInput(new Form_Input('descr', '*Description', 'text', ''))->setHelp('Shown in lists.');
	$s->addInput(new Form_Select('mode', 'Mode', 'a', array('a' => 'A')));
	$s->addInput(new Form_Checkbox('on', 'Enable', 'Turn it on', true));
	$s->addInput(new Form_Checkbox('bare', 'Plain box', '', true));
	$s->addInput(new Form_IpAddress('addr', 'Address', ''))->addMask('addr_bits', 24);
	$s->addInput(new Form_Input('secret', 'Hidden', 'hidden', ''));
	$g = new Form_Group('Ports');
	$g->add(new Form_Input('from', 'From', 'text', ''));
	$g->add(new Form_Input('to', 'To', 'text', ''));
	$g->setHelp('A range.');
	$s->add($g);
	for ($i = 0; $i < 2; $i++) {
		$r = new Form_Group($i ? '' : 'Entry');
		$r->addClass('repeatable');
		$r->add(new Form_Input("net{$i}", 'Network', 'text', ''))->setHelp('Network');
		$r->add(new Form_Button("deleterow{$i}", 'Delete', null, 'fa-solid fa-trash-can'));
		$s->add($r);
	}
	$m = new Form_MultiCheckboxGroup('Days');
	$m->add(new Form_MultiCheckbox('mon', 'Mon', 'Monday', false));
	$s->add($m);
	$form->add($s);
	return $form;
};
$form = $build();
$html = (string)$form;
$x = dom($html);

check(name_of($x, 'descr') === 'Description', 'a single field takes the group label, without the star');
check(name_of($x, 'mode') === 'Mode', 'a select has a name');
check(name_of($x, 'bare') === 'Plain box', 'a checkbox without its own text takes the group label');
check(name_of($x, 'on') === '', 'a checkbox with its own text keeps that as its name');
check(name_of($x, 'addr') === 'Address' && name_of($x, 'addr_bits') === 'Prefix length', 'an address and its mask are named');
check(name_of($x, 'from') === 'Ports: From' && name_of($x, 'to') === 'Ports: To', 'fields sharing a label have their own names');
check(name_of($x, 'net0') === 'Entry: Network' && name_of($x, 'net1') === 'Network', 'repeated rows are named without ids');
check($x->query("//*[@id='secret'][@aria-labelledby or @aria-label]")->length === 0, 'hidden fields are left alone');
check($x->query("//*[@role='group'][@aria-labelledby]")->length === 1, 'a set of checkboxes is a named group');
check($x->query("//label[@for]")->length === 0, 'labels are still not clickable unless the user asked for it');

$descr = $x->query("//*[@id='descr']")->item(0);
$help = $x->query("//*[@id='" . $descr->getAttribute('aria-describedby') . "']")->item(0);
check($help && trim($help->textContent) === 'Shown in lists.', 'help text is tied to its field');
$from = $x->query("//*[@id='from']")->item(0);
$help = $x->query("//*[@id='" . $from->getAttribute('aria-describedby') . "']")->item(0);
check($help && trim($help->textContent) === 'A range.', "a group's help is tied to its first field");
check($x->query("//*[@id='net0'][@aria-describedby]")->length === 0, 'rows that JS copies carry no help ids');

$ids = array();
foreach ($x->query('//*[@id]') as $el) {
	$ids[] = $el->getAttribute('id');
}
check(count($ids) === count(array_unique($ids)), 'no id is used twice');
check((string)$form === $html, 'rendering a form again gives the same markup');

$user_settings['webgui']['webguileftcolumnhyper'] = true;
check(dom((string)$build())->query("//label[@for='descr']")->length === 1, 'the clickable label preference still works');

/* --------------------------------------------------------------- action bar */

$form = new Form();
fs_form_cancel($form, 'x.php');
$x = dom((string)$form);
check(bar_buttons($x) === array('Cancel', 'Save'), 'Cancel, then Save last');
check($x->query("//*[contains(@class,'visually-hidden')]")->length === 0, 'Save is the only submit button: no copy needed');

$form = new Form();
$form->addGlobal(new Form_Button('force', 'Save & Force Update', null, 'fa-solid fa-rotate'))->addClass('btn-outline-secondary');
fs_form_cancel($form, 'x.php');
$x = dom((string)$form);
check(bar_buttons($x) === array('Save & Force Update', 'Cancel', 'Save'), 'other buttons come before Cancel');
$first = $x->query("//form//button[@type='submit']")->item(0);
check($first->getAttribute('name') === 'save' && $first->getAttribute('value') === 'Save', 'Enter still saves');
check($first->getAttribute('tabindex') === '-1' && $first->getAttribute('aria-hidden') === 'true' && !$first->hasAttribute('id'),
    'the copy is out of reach and has no id');

$form = new Form(false);
$form->addGlobal(new Form_Button('go', 'Next', null, 'fa-solid fa-play'))->addClass('btn-primary btn-lg');
$form->addGlobal(new Form_Button('drop', 'Remove', null, 'fa-solid fa-trash-can'))->addClass('btn-danger');
fs_form_cancel($form, 'x.php');
check(bar_buttons(dom((string)$form)) === array('Cancel', 'Remove', 'Next'), 'the primary button is found by its class');

$button = new Form_Button('submit', 'Install', null, 'fa-solid fa-check');
$button->addClass('btn-success');
$form = new Form($button);
fs_form_cancel($form, 'x.php');
check(bar_buttons(dom((string)$form)) === array('Cancel', 'Install'), "a package's own save button stays last");

$form = new Form('Save', false);
check(dom((string)$form)->query("//button[@id='save'][@disabled]")->length === 1, 'a read-only form keeps its disabled Save');

echo "WebUiFormSmokeTest: OK\n";
