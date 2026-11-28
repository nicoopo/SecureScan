<?php

namespace App\Service\Analyzer;

/**
 * Accès aux fichiers d'un projet analysé, qui n'est pas fiable : un dépôt Git peut contenir des liens
 * symboliques (git clone les recrée) vers des fichiers du serveur, comme /proc/self/environ ou .env.local.
 * Lus comme des fichiers du projet, leur contenu finissait dans les constats affichés à l'utilisateur.
 */
final class ProjectFiles
{
    private const SKIPPED_DIRS = ['vendor', 'node_modules', '.git'];

    /**
     * Fichiers réguliers du projet : ni liens symboliques, ni contenu de vendor/, node_modules/ et .git/
     * (ces dossiers ne sont pas parcourus du tout).
     *
     * @param list<string>|null $extensions extensions acceptées (en minuscules), null = toutes
     * @return \Generator<string> chemins absolus
     */
    public static function in(string $dir, ?array $extensions = null): \Generator
    {
        if (!is_dir($dir)) {
            return;
        }

        $files = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $f): bool => !$f->isLink()
                && !($f->isDir() && in_array($f->getFilename(), self::SKIPPED_DIRS, true)),
        ));

        foreach ($files as $file) {
            /** @var \SplFileInfo $file */
            if (!$file->isFile()) {
                continue;
            }
            if ($extensions !== null && !in_array(strtolower($file->getExtension()), $extensions, true)) {
                continue;
            }

            yield $file->getPathname();
        }
    }

    /**
     * Vrai si $path est un fichier qui reste dans le projet une fois tous les liens résolus
     * (le fichier lui-même ou un dossier parent, comme config -> /var/www/html/config).
     * À appeler avant toute lecture directe d'un chemin construit à partir du projet.
     */
    public static function isInside(string $projectPath, string $path): bool
    {
        $root = realpath($projectPath);
        $real = realpath($path);

        return $root !== false && $real !== false && is_file($real)
            && str_starts_with($real, rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR);
    }
}
