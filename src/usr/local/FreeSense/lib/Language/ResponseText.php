<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Language;

/*
 * Translate the human text of one JSON response body: the error message and field messages, and the receipt fields that
 * carry server sentences. Codes, field names and account data (descriptions, names, log lines) are never touched; text
 * is found by where it sits, not by what it says. A package's own text (registration titles, menu labels, command and
 * field labels, dashboard widget text, service rows) is translated where the server serves it, from the catalogue the
 * package ships.
 */
final readonly class ResponseText {
	/** Keys of the data object itself that hold server sentences (a receipt or a report). */
	private const array RECEIPT = ['message', 'warnings', 'blocked', 'notes', 'unsupported', 'required', 'pending'];
	/** Keys that hold a server sentence wherever they appear in the data (a row's last error). */
	private const array ROW = ['last_error', 'error'];
	/** Package registrations hold text an operator reads: the page lists of the session, and the pages' commands. */
	private const array PACKAGE_PAGES = ['packagePages', 'servicePages'];
	private const string PACKAGE_COMMANDS = '/api/v1/packages/';
	private const int DEPTH = 12;

	public function __construct(private Translator $translator) {}

	public function body(array $body): array {
		if (isset($body['error']) && is_array($body['error'])) {
			$error = $body['error'];
			if (isset($error['message']) && is_string($error['message'])) {
				$error['message'] = $this->translator->message($error['message']);
			}
			// FormError sends the fields as an object, so that none is an empty list.
			if (isset($error['fields']) && $error['fields'] instanceof \stdClass) {
				$error['fields'] = (object)$this->all(get_object_vars($error['fields']));
			} elseif (isset($error['fields']) && is_array($error['fields'])) {
				$error['fields'] = $this->all($error['fields']);
			}
			$body['error'] = $error;
		}
		if (isset($body['data']) && is_array($body['data'])) {
			$body['data'] = $this->data($body['data'], 0);
		}
		return $body;
	}

	private function data(array $node, int $depth): array {
		if ($depth === 0 && isset($node['id'], $node['title'], $node['values']) && is_string($node['id']) && is_string($node['title'])) {
			// The detail of a package page: its title and the labels of its query fields.
			$node['title'] = $this->translator->message($node['title']);
			if (isset($node['queryFields']) && is_array($node['queryFields'])) {
				$node['queryFields'] = array_map($this->labelled(...), $node['queryFields']);
			}
		}
		if (isset($node['id']) && is_string($node['id']) && str_starts_with($node['id'], 'package-')) {
			// A package's menu entry, tab group or service row.
			$node = $this->packageRow($node);
		}
		foreach ($node as $key => $value) {
			if ($depth === 0 && in_array($key, self::PACKAGE_PAGES, true) && is_array($value)) {
				$node[$key] = array_map($this->packagePage(...), $value);
			} elseif ($key === 'operations' && ($value instanceof \stdClass || is_array($value))) {
				// The forms list sends its commands as an object, so that none is an empty list.
				$commands = array_map($this->packageCommand(...), $value instanceof \stdClass ? get_object_vars($value) : $value);
				$node[$key] = $value instanceof \stdClass ? (object)$commands : $commands;
			} elseif (is_string($key) && str_starts_with($key, 'pkg-') && is_array($value) && isset($value['package'], $value['title'])) {
				// A package's dashboard widget in the catalogue of the layout.
				foreach (['title', 'description'] as $field) {
					if (isset($value[$field]) && is_string($value[$field])) {
						$value[$field] = $this->translator->message($value[$field]);
					}
				}
				$node[$key] = $value;
			} elseif ($depth === 0 && in_array($key, self::RECEIPT, true)) {
				$node[$key] = $this->all($value);
			} elseif ($depth === 0 && $key === 'facts' && is_array($value) && isset($value['removes'])) {
				$value['removes'] = $this->all($value['removes']);
				$node[$key] = $value;
			} elseif (is_string($value)) {
				// A row with a state carries its message (dynamic DNS); a log line has none.
				// A package status carries its summary beside the state.
				if (in_array($key, self::ROW, true) || ($key === 'message' && (array_key_exists('state', $node) || array_key_exists('status', $node)))
					|| ($key === 'summary' && array_key_exists('state', $node))) {
					$node[$key] = $this->translator->message($value);
				}
			} elseif (is_array($value) && $depth < self::DEPTH) {
				$node[$key] = $this->data($value, $depth + 1);
			}
		}
		return $node;
	}

	/** The label of a descriptor or entry. */
	private function labelled(mixed $item): mixed {
		if (is_array($item) && isset($item['label']) && is_string($item['label'])) {
			$item['label'] = $this->label($item['label']);
		}
		return $item;
	}

	/** A menu or page label; a label that was made unique with its section ("Title (Services)") keeps that suffix, translated. */
	private function label(string $text): string {
		if (preg_match('/\A(.+) \((Services|VPN|Status|System)\)\z/u', $text, $found) === 1) {
			return $this->translator->message($found[1]) . ' (' . $this->translator->message($found[2]) . ')';
		}
		return $this->translator->message($text);
	}

	/** One entry of the session's package page list: the title, the menu title and the tab label. */
	private function packagePage(mixed $page): mixed {
		if (!is_array($page)) {
			return $page;
		}
		foreach (['title', 'menuTitle'] as $field) {
			if (isset($page[$field]) && is_string($page[$field])) {
				$page[$field] = $this->translator->message($page[$field]);
			}
		}
		if (isset($page['tab']) && is_array($page['tab'])) {
			$page['tab'] = $this->labelled($page['tab']);
		}
		return $page;
	}

	/** A menu entry, tab group (and its tabs) or service row of a package. */
	private function packageRow(array $row): array {
		$row = $this->labelled($row);
		foreach (['name', 'description'] as $field) {
			if (isset($row[$field]) && is_string($row[$field])) {
				$row[$field] = $this->translator->message($row[$field]);
			}
		}
		if (isset($row['items']) && is_array($row['items']) && array_is_list($row['items'])) {
			$row['items'] = array_map(fn(mixed $item): mixed => is_array($item) && !isset($item['id']) ? $this->labelled($item) : $item, $row['items']);
		}
		return $row;
	}

	/** A package command of the forms list: its label, confirmation and the labels of its fields. Core commands are left to the browser. */
	private function packageCommand(mixed $command): mixed {
		if (!is_array($command) || !is_string($command['path'] ?? null) || !str_starts_with($command['path'], self::PACKAGE_COMMANDS)) {
			return $command;
		}
		foreach (['label', 'confirmation'] as $field) {
			if (isset($command[$field]) && is_string($command[$field])) {
				$command[$field] = $this->translator->message($command[$field]);
			}
		}
		if (isset($command['fields']) && is_array($command['fields'])) {
			$command['fields'] = array_map($this->labelled(...), $command['fields']);
		}
		return $command;
	}

	private function all(mixed $value): mixed {
		if (is_string($value)) {
			return $this->translator->message($value);
		}
		return is_array($value) ? array_map($this->all(...), $value) : $value;
	}
}
