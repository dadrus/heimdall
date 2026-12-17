import { Tab } from "bootstrap"

for (const element of document.querySelectorAll('.content-tabs')) {
    const triggers = element.querySelectorAll(':scope > [role="tablist"] [data-bs-toggle="tab"]')
    if (!triggers.length) continue
    for (const trigger of triggers) Tab.getOrCreateInstance(trigger)
    element.classList.add('is-enhanced')
}
