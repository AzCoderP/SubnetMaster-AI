/* Attach CSRF tokens to same-origin mutations, including legacy fetch calls. */
(() => {
    const token = () => document.querySelector('meta[name="csrf-token"]')?.content || '';
    const original = window.fetch.bind(window);
    window.fetch = (input, options = {}) => {
        const target = new URL(input instanceof Request ? input.url : input, location.href);
        const method = (options.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
        if (target.origin === location.origin && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
            const headers = new Headers(options.headers || (input instanceof Request ? input.headers : undefined));
            headers.set('X-CSRF-Token', token());
            options = {...options, headers};
        }
        return original(input, options);
    };
    function attach(form) {
        if ((form.method || 'get').toLowerCase() !== 'post' || new URL(form.action, location.href).origin !== location.origin) return;
        let field = form.querySelector('input[name="csrf_token"]');
        if (!field) { field = document.createElement('input'); field.type = 'hidden'; field.name = 'csrf_token'; form.append(field); }
        field.value = token();
    }
    document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('form').forEach(attach));
    document.addEventListener('submit', event => { if (event.target instanceof HTMLFormElement) attach(event.target); }, true);
})();
