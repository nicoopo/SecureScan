<?php

/*
 * Échoue si composer.lock contient un composant Symfony d'une autre version mineure que
 * extra.symfony.require (ex. 8.1.*). Dependabot n'utilise pas Symfony Flex et ignore cette
 * contrainte : en mettant à jour un autre paquet, il a déjà fait passer des dépendances
 * indirectes en 8.2 et mélangé deux versions mineures de Symfony.
 *
 * Usage : php .github/check-symfony-version.php [chemin/du/projet]
 */

$dir = rtrim($argv[1] ?? dirname(__DIR__), '/');
$required = json_decode(file_get_contents("$dir/composer.json"), true)['extra']['symfony']['require'] ?? null;
if (!$required || !preg_match('/^(\d+)\.(\d+)\.\*$/', $required, $req)) {
    fwrite(STDERR, "extra.symfony.require absent ou au format inattendu : " . var_export($required, true) . PHP_EOL);
    exit(1);
}

$lock = json_decode(file_get_contents("$dir/composer.lock"), true);
$mismatched = [];
foreach ([...$lock['packages'], ...$lock['packages-dev']] as $package) {
    // Seuls les composants qui suivent la version de Symfony (même majeure) sont comparés ;
    // les bundles versionnés à part (monolog-bundle, ux-*, flex...) ont une autre majeure.
    if (str_starts_with($package['name'], 'symfony/')
        && preg_match('/^v?(\d+)\.(\d+)\./', $package['version'], $v)
        && $v[1] === $req[1] && $v[2] !== $req[2]) {
        $mismatched[] = "{$package['name']} {$package['version']}";
    }
}

if ($mismatched) {
    fwrite(STDERR, "Composants Symfony hors de $required :" . PHP_EOL . '  ' . implode(PHP_EOL . '  ', $mismatched) . PHP_EOL
        . "Corriger avec : composer update <paquets> (Symfony Flex applique alors extra.symfony.require)." . PHP_EOL);
    exit(1);
}

echo "Tous les composants Symfony sont en $required." . PHP_EOL;
