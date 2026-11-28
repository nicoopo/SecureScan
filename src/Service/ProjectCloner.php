<?php
namespace App\Service;

use App\Entity\Project;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Process\Process;

class ProjectCloner{
    /** shortcut: GitLab auto-hébergé non pris en charge, rendre la liste configurable si besoin */
    public const TOKEN_HOSTS = ['github.com', 'gitlab.com'];

    private string $workDir;

    /** Plafonds contre les « zip bombs » (archive minuscule qui occupe des Go une fois extraite). */
    public function __construct(
        #[Autowire('%app.projects_dir%')]
        string $workDir,
        private readonly int $maxZipEntries = 20_000,
        private readonly int $maxZipUncompressedBytes = 500 * 1024 * 1024,
        private readonly ?GitTokenCipher $tokenCipher = null,
    ){
        $this->workDir = $workDir;
    }

    public function clone(Project $project): string{
        $dest = $this->workDir . '/' . uniqid('project_', true);
        // Lève une exception explicite (droits, disque plein) au lieu de laisser git échouer plus loin (#54)
        (new Filesystem())->mkdir($dest, 0755);

        try {
            $this->fill($project, $dest);
        } catch (\Throwable $e) {
            // Clone ou extraction raté : le dossier partiel ne sert à rien et resterait sur le disque (#60)
            $this->remove($dest);

            throw $e;
        }

        return $dest;
    }

    /**
     * Supprime un clone ou un dossier extrait. Refuse tout chemin hors du dossier de travail :
     * le chemin vient de la base (Project::localPath), on ne supprime donc jamais ailleurs.
     * Les liens symboliques du projet sont supprimés sans être suivis (Filesystem::remove).
     */
    public function remove(?string $path): void
    {
        $root = realpath($this->workDir);
        $real = $path ? realpath($path) : false;
        if ($root === false || $real === false || !str_starts_with($real, rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)) {
            return;
        }

        (new Filesystem())->remove($real);
    }

    private function fill(Project $project, string $dest): void
    {
        if ($project->getSource() === Project::SOURCE_GIT) {
            $url   = (string) $project->getRepositoryUrl();
            $owner = $project->getOwner();
            $token = $owner?->hasGitToken() ? $this->tokenCipher?->decrypt($owner->getGitToken()) : null;
            $env   = $token !== null ? self::gitAuthEnvironment($url, $owner->getGitUsername() ?: 'oauth2', $token) : [];

            // Seul https est autorisé (pas de file://, chemin local, ssh, ext::) ; « -- » empêche une URL commençant par « - » d'être lue comme une option.
            $process = new Process([
                'git', '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
                'clone', '--depth=1', '--', $url, $dest,
            ], null, $env + ['GIT_TERMINAL_PROMPT' => '0']);
            $process->setTimeout(300);
            $process->run();

            if (!$process->isSuccessful()) {
                $output = $process->getErrorOutput() . $process->getOutput();
                if ($token !== null) {
                    $output = str_replace([$token, base64_encode(($owner->getGitUsername() ?: 'oauth2') . ':' . $token)], '***', $output);
                }
                throw new \RuntimeException('Échec du clonage Git : ' . $output);
            }
        } else {
            $zipPath = $project->getZipPath();
            if (!$zipPath || !file_exists($zipPath)) {
                throw new \RuntimeException('Archive ZIP introuvable : ' . $zipPath);
            }

            $zip = new \ZipArchive();
            if ($zip->open($zipPath) !== true) {
                throw new \RuntimeException('Impossible d\'ouvrir l\'archive ZIP.');
            }
            try {
                $this->assertSafeZip($zip);
                $zip->extractTo($dest);
            } finally {
                $zip->close();
            }
        }
    }

    /**
     * Configuration Git passée par l'environnement (GIT_CONFIG_*, Git >= 2.31) : le token n'apparaît
     * ni dans les arguments du processus, ni dans l'URL, ni dans .git/config. L'en-tête n'est envoyé
     * qu'à l'hôte du dépôt. Nom d'utilisateur « oauth2 » par défaut : accepté par GitHub et GitLab.
     *
     * Vide si l'hôte n'est pas dans TOKEN_HOSTS : une URL piégée ne doit pas recevoir le token.
     *
     * @return array<string, string>
     */
    public static function gitAuthEnvironment(string $repositoryUrl, string $username, string $token): array
    {
        $parts = parse_url($repositoryUrl);
        $host = strtolower($parts['host'] ?? '');
        if (!in_array($host, self::TOKEN_HOSTS, true) || isset($parts['port'])) {
            return [];
        }
        $origin = 'https://' . $host . '/';

        return [
            'GIT_CONFIG_COUNT'   => '1',
            'GIT_CONFIG_KEY_0'   => 'http.' . $origin . '.extraHeader',
            'GIT_CONFIG_VALUE_0' => 'Authorization: Basic ' . base64_encode($username . ':' . $token),
        ];
    }

    /** Refuse l'archive avant extraction : trop de fichiers, trop volumineuse décompressée, ou chemin qui sort du dossier. */
    private function assertSafeZip(\ZipArchive $zip): void
    {
        if ($zip->numFiles > $this->maxZipEntries) {
            throw new \RuntimeException(sprintf('Archive ZIP refusée : %d fichiers (maximum %d).', $zip->numFiles, $this->maxZipEntries));
        }

        $total = 0;
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $entry = $zip->statIndex($i);
            if ($entry === false) {
                throw new \RuntimeException('Archive ZIP illisible.');
            }

            $name = $entry['name'];
            $isAbsolute = str_starts_with($name, '/') || str_starts_with($name, '\\') || preg_match('/^[A-Za-z]:/', $name);
            $segments = array_map('strtolower', preg_split('#[/\\\\]#', $name));
            // .git : SecureScan lance git dans le dossier extrait (fix accepté) ; un .git/config fourni par
            // l'archive (core.fsmonitor, filtres, hooks) ferait exécuter ses commandes sur le serveur.
            if ($isAbsolute || in_array('..', $segments, true) || in_array('.git', $segments, true)) {
                throw new \RuntimeException('Archive ZIP refusée : chemin interdit « ' . $name . ' ».');
            }

            // Taille déclarée dans l'archive ; libzip vérifie à l'extraction qu'elle correspond au contenu réel
            $total += $entry['size'];
            if ($total > $this->maxZipUncompressedBytes) {
                throw new \RuntimeException(sprintf('Archive ZIP refusée : plus de %d Mo une fois décompressée.', intdiv($this->maxZipUncompressedBytes, 1024 * 1024)));
            }
        }
    }

    /** Détecte le langage principal d'un projet cloné à partir de ses fichiers de manifeste racine. */
    public function detectLanguage(string $projectPath): string
    {
        $markers = [
            'composer.json'    => Project::LANGUAGE_PHP,
            'package.json'     => Project::LANGUAGE_JAVASCRIPT,
            'requirements.txt' => Project::LANGUAGE_PYTHON,
            'pyproject.toml'   => Project::LANGUAGE_PYTHON,
            'go.mod'           => Project::LANGUAGE_GO,
            'Gemfile'          => Project::LANGUAGE_RUBY,
            'pom.xml'          => Project::LANGUAGE_JAVA,
            'build.gradle'     => Project::LANGUAGE_JAVA,
        ];

        foreach ($markers as $file => $language) {
            if (file_exists($projectPath . '/' . $file)) {
                return $language;
            }
        }

        return Project::LANGUAGE_UNKNOWN;
    }
}
