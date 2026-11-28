import { Controller } from '@hotwired/stimulus';

/*
 * Bouton "Partager" du rapport : demande un lien public à ReportController::generateShareLink(),
 * l'affiche et le copie dans le presse-papiers.
 */
export default class extends Controller {
    static targets = ['button', 'link'];
    static values = { url: String, csrfToken: String };

    share() {
        this.buttonTarget.disabled = true;

        fetch(this.urlValue, {
            method: 'POST',
            headers: { 'X-CSRF-Token': this.csrfTokenValue },
        })
            .then((response) => {
                if (!response.ok) throw new Error();
                return response.json();
            })
            .then((data) => {
                this.linkTarget.value = data.url;
                this.linkTarget.classList.remove('hidden');
                this.linkTarget.select();
                // shortcut: sans HTTPS le presse-papiers est refusé ; le lien reste sélectionné à copier
                navigator.clipboard?.writeText(data.url).catch(() => {});
            })
            .catch(() => {
                this.linkTarget.value = 'Échec de la création du lien.';
                this.linkTarget.classList.remove('hidden');
            })
            .finally(() => {
                this.buttonTarget.disabled = false;
            });
    }
}
