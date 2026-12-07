document.addEventListener('DOMContentLoaded', () => {
    const button = document.getElementById('academy-expand-all');
    const modules = [...document.querySelectorAll('.academy-module')];
    if (!button) return;
    function reflectState() {
        const allOpen = modules.length > 0 && modules.every(module => module.open);
        button.querySelector('span').textContent = allOpen ? button.dataset.collapseLabel : button.dataset.expandLabel;
        button.querySelector('i').className = `fas fa-chevron-${allOpen ? 'up' : 'down'}`;
    }
    button.addEventListener('click', () => {
        const expand = !modules.every(module => module.open);
        modules.forEach(module => { module.open = expand; });
        reflectState();
    });
    modules.forEach(module => module.addEventListener('toggle', reflectState));
    reflectState();
});
