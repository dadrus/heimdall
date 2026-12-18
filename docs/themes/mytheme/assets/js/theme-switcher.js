import Dropdown from 'bootstrap/js/src/dropdown.js'
import { applyPreference, readPreference, savePreference, watchSystemPreference } from './theme-preference.js'

const switcher = document.querySelector('.theme-switcher')
if (switcher) {
    const toggle = switcher.querySelector('[data-bs-toggle="dropdown"]')
    const choices = switcher.querySelectorAll('[data-theme-choice]')
    const icon = toggle.querySelector('.bi')
    const dropdown = Dropdown.getOrCreateInstance(toggle)
    const icons = { light: 'sun', dark: 'moon', system: 'display' }

    function select(preference) {
        applyPreference(preference)
        icon.className = 'bi bi-' + icons[preference]
        const label = 'Appearance: ' + preference[0].toUpperCase() + preference.slice(1)
        toggle.setAttribute('aria-label', label)
        toggle.title = label
        for (const choice of choices) {
            choice.setAttribute('aria-pressed', String(choice.dataset.themeChoice === preference))
        }
    }

    // Preserve the choice initialized in the head, even when storage is unavailable.
    if (!document.documentElement.dataset.themePreference) watchSystemPreference()
    select(document.documentElement.dataset.themePreference || readPreference())

    for (const choice of choices) {
        choice.addEventListener('click', () => {
            const preference = choice.dataset.themeChoice
            select(preference)
            savePreference(preference)
            dropdown.hide()
            toggle.focus()
        })
    }

    switcher.setAttribute('data-ready', '')
}
