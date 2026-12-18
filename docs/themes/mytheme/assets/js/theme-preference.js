// Shared by the early initialization and the interactive switch.
const storageKey = 'heimdall:theme'
const systemScheme = window.matchMedia('(prefers-color-scheme: dark)')

export function readPreference() {
    try {
        const value = localStorage.getItem(storageKey)
        if (value === 'light' || value === 'dark') return value
    } catch {
        // Storage is optional; the system preference remains available.
    }
    return 'system'
}

export function applyPreference(preference) {
    document.documentElement.dataset.themePreference = preference
    document.documentElement.dataset.bsTheme = preference === 'system'
        ? (systemScheme.matches ? 'dark' : 'light')
        : preference
}

export function savePreference(preference) {
    try {
        if (preference === 'system') localStorage.removeItem(storageKey)
        else localStorage.setItem(storageKey, preference)
    } catch {
        // Still apply the choice for this page.
    }
}

export function watchSystemPreference() {
    systemScheme.addEventListener('change', () => {
        if (document.documentElement.dataset.themePreference === 'system') {
            applyPreference('system')
        }
    })
}
