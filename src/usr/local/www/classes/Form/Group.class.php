<?php
/*
 * Group.class.php
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2004-2013 BSD Perimeter
 * Copyright (c) 2013-2016 Electric Sheep Fencing
 * Copyright (c) 2014-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2025-2026 The FreeSense Project
 * Copyright (c) 2015 Sjon Hortensius
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

class Form_Group extends Form_Element
{
	protected $_tagName = 'div';
	protected $_attributes = array(
		'class' => array('form-group' => true),
	);
	protected $_title;
	protected $_inputs = array();
	protected $_labelTarget;
	protected $_help;
	protected $_helpParams = array();
	protected $_labelId;

	public function __construct($title)
	{
		$this->_title = $title;
	}

	public function add(Form_Input $input)
	{
		array_push($this->_inputs, $input);
		$input->_setParent($this);

		// Defaults to first input
		if (!isset($this->_labelTarget))
			$this->_labelTarget = $input;

		return $input;
	}

	public function setLabelTarget(Form_Input $input)
	{
		$this->_labelTarget = $input;
	}

	public function setHelp()
	{
		$args = func_get_args();
		$arg0_len = strlen($args[0]);

		if (($arg0_len > 0) && ($arg0_len < 4096)) {
			$args[0] = gettext($args[0]);
		}

		if (func_num_args() == 1) {
			$this->_help = $args[0];
		} else {
			$this->_help = call_user_func_array('sprintf', $args);
		}

		$this->_helpParams = "";

		return $this;
	}

	public function enableDuplication($max = null, $horiz = false)
	{
		if ($horiz)
			$this->addClass('user-duplication-horiz');	// added buttons are 2 cols wide with no offset
		else
			$this->addClass('user-duplication');		// added buttons 10 cols wide with 2 col offset

		if (isset($max))
			$this->_attributes['data-duplicate-max'] = $max;

		foreach ($this->_inputs as $input)
			$input->setIsRepeated();

		return $this;
	}

	/* A title as plain, translated text: without the "required" star and markup. */
	public static function plainTitle($title): string
	{
		$title = trim(strip_tags((string)$title));

		return ($title === '') ? '' : ltrim(gettext($title), '*');
	}

	/* An id for this group's label or help text, unique on the page and the same on every render. */
	protected function _uid(): string
	{
		static $count = 0;

		if (!isset($this->_labelId))
			$this->_labelId = 'fs-label-' . ++$count;

		return $this->_labelId;
	}

	/*
	 * Give every field a name for screen readers. The label only gets a "for"
	 * when the user wants clicks on it to reach the field, so it is referenced
	 * with aria-labelledby. In a group of several fields, and in rows that JS
	 * copies, each field gets its own text instead. Returns whether the label
	 * is referenced.
	 */
	protected function _nameInputs(): bool
	{
		$group = self::plainTitle($this->_title);
		$copied = $this->hasClass('repeatable') || $this->hasClass('user-duplication') || $this->hasClass('user-duplication-horiz');
		$referenced = false;

		foreach ($this->_inputs as $input)
		{
			if ($input->getAttribute('aria-labelledby') === $this->_uid())
				$referenced = true;	// rendered before
			if ($input->hasOwnName() || $input->hasAttribute('aria-label') || $input->hasAttribute('aria-labelledby') ||
			    (strtolower((string)$input->getType()) == 'hidden'))
				continue;

			if ((count($this->_inputs) == 1) && !$copied && ($group !== ''))
			{
				$input->setAttribute('aria-labelledby', $this->_uid());
				$referenced = true;
				continue;
			}

			$own = self::plainTitle($input->getTitle());
			if (($group !== '') && ($own !== '') && ($own !== $group))
				$own = $group . ': ' . $own;
			if ($own === '')
				$own = $group;
			if ($own !== '')
				$input->setAttribute('aria-label', $own);
		}

		return $referenced;
	}

	protected function _getHelp()
	{
		if (empty($this->_help))
			return null;

		$group = new Form_Element;
		$group->addClass('col-sm-'. Form::MAX_INPUT_WIDTH, 'col-sm-offset-'. Form::LABEL_WIDTH);

		$help = $this->_help;

		$id = '';
		if (isset($this->_labelTarget) && !$this->hasClass('repeatable') && !$this->hasClass('user-duplication') &&
		    !$this->hasClass('user-duplication-horiz')) {
			$help_id = 'fs-help-' . $this->_uid();
			$this->_labelTarget->addDescribedBy($help_id);
			$id = ' id="' . $help_id . '"';
		}

		return <<<EOT
	{$group}
		<span class="form-text help-block"{$id}>
			{$help}
		</span>
	</div>
EOT;
	}

	public function __toString()
	{
		global $user_settings;

		$element = parent::__toString();

		// Automatically determine width for inputs without explicit set
		$spaceLeft = Form::MAX_INPUT_WIDTH;
		$missingWidth = array();

		foreach ($this->_inputs as $input)
		{
			if (count($this->_inputs) > 1 && !$input->hasAttribute('placeholder'))
				$input->setPlaceholder($input->getTitle());

			$width = $input->getWidth();

			if (isset($width))
				$spaceLeft -= $width;
			else
				array_push($missingWidth, $input);
		}

		foreach ($missingWidth as $input) {
			$input->setWidth($spaceLeft / count($missingWidth));
		}

		$target = null;
		$hidden = false;
		if (strtolower((string)$this->_labelTarget->getType()) == 'hidden') {
			$hidden = true;
		}

		$form_controls = array('input', 'select', 'button', 'textarea', 'option', 'optgroup', 'fieldset', 'label');

		if (in_array(strtolower($this->_labelTarget->getTagName()), $form_controls) && !$hidden) {
			$target = $this->_labelTarget->getId();
		}

		$help = $this->_getHelp();	// before the inputs: it adds aria-describedby
		$named = $this->_nameInputs();
		$inputs = implode('', $this->_inputs);

		if (!$user_settings['webgui']['webguileftcolumnhyper']) {
			$target = null;
		}

		$label = new Form_Element('label', false, ['for' => $target, 'id' => $named ? $this->_uid() : null]);
		$label->addClass('col-sm-'.Form::LABEL_WIDTH, 'control-label');

		$title = '';
		if (!empty(trim((string)$this->_title)) || is_numeric($this->_title)) {
			$title = htmlspecialchars(gettext($this->_title));

			// If the element tile (label) begins with a '*', remove the '*' and add a span with class
			// 'element-required'. Text decoration can then be added in the CSS to indicate that this is a
			// required field
			if (substr($title, 0, 1 ) === "*" ) {
				$title = '<span class="element-required">' . substr($title, 1) . '</span>';
			} else {
				$title = '<span>' . $title . '</span>';
			}
		}

		return <<<EOT
	{$element}
		{$label}
			{$title}
		</label>
		{$inputs}
		{$help}
	</div>
EOT;
	}
}
