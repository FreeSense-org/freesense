<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Language\LanguageChoice;

/* Request language: account, else system, else English; only discovered codes count. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function choiceCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

$choice = new LanguageChoice(['en_US', 'de_DE', 'fr_FR']);
choiceCheck($choice->choose('fr_FR', 'de_DE') === 'fr_FR', 'The account language comes first.');
choiceCheck($choice->choose('', 'de_DE') === 'de_DE' && $choice->choose(null, 'de_DE') === 'de_DE', 'An empty account language falls to the system language.');
choiceCheck($choice->choose('es_ES', 'de_DE') === 'de_DE', 'An unknown account language falls to the system language.');
choiceCheck($choice->choose('es_ES', 'it_IT') === 'en_US' && $choice->choose('', '') === 'en_US' && $choice->choose() === 'en_US', 'Nothing usable is English.');
choiceCheck($choice->choose('en_US', 'de_DE') === 'en_US', 'English can be chosen over a German system language.');
choiceCheck((new LanguageChoice([]))->choose('de_DE', 'de_DE') === 'en_US', 'A language that was not discovered is never chosen.');
choiceCheck($choice->choose('../etc', 'DE_de', 'fr_FR') === 'fr_FR', 'A malformed code is skipped; later candidates still count.');
echo "LanguageChoice: account, system, English.\n";
