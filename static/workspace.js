/* Shared navigation, search, configuration tabs and workspace settings. */
function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('theme', theme);
    const icon = document.getElementById('theme-icon');
    if (icon) icon.className = `fas fa-${theme === 'light' ? 'sun' : 'moon'}`;
    document.querySelectorAll('[data-theme-choice]').forEach(button => {
        button.classList.toggle('active', button.dataset.themeChoice === theme);
    });
}
function cycleTheme() { setTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'); }
function workspaceToast(message) {
    const toast = document.querySelector('.workspace-toast');
    toast.textContent = message;
    toast.hidden = false;
    clearTimeout(window.workspaceToastTimer);
    window.workspaceToastTimer = setTimeout(() => { toast.hidden = true; }, 2500);
}
async function workspaceCopy(text) {
    try {
        await navigator.clipboard.writeText(text);
        workspaceToast(window.workspaceLabels.copied || 'Copied');
    } catch (_) {
        workspaceToast('Clipboard unavailable. Select the text and copy it manually.');
    }
}
function workspaceDownload(text, filename) {
    const url = URL.createObjectURL(new Blob([text], {type:'text/plain;charset=utf-8'}));
    const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}
document.addEventListener('DOMContentLoaded', () => {
    setTheme(document.documentElement.dataset.theme);
    const scrim = document.querySelector('.sidebar-scrim');
    const sidebar = document.querySelector('.app-sidebar');
    const toggle = document.querySelector('.menu-toggle');
    let menuReturnFocus = null;
    const mobileMenu = window.matchMedia('(max-width:900px)');
    function syncSidebar() {
        const hidden = mobileMenu.matches && !document.body.classList.contains('menu-open');
        sidebar.inert = hidden;
        if(hidden) sidebar.setAttribute('aria-hidden','true'); else sidebar.removeAttribute('aria-hidden');
    }
    syncSidebar(); mobileMenu.addEventListener('change',syncSidebar);
    function closeMenu() {
        document.body.classList.remove('menu-open'); scrim.hidden = true;
        toggle.setAttribute('aria-expanded', 'false');
        syncSidebar();
        if (menuReturnFocus) menuReturnFocus.focus();
    }
    function openMenu(event) {
        menuReturnFocus = event.currentTarget;
        document.body.classList.add('menu-open'); scrim.hidden = false;
        toggle.setAttribute('aria-expanded','true');
        syncSidebar();
        sidebar.querySelector('.sidebar-close').focus();
    }
    toggle.addEventListener('click', openMenu);
    document.querySelector('.mobile-more').addEventListener('click', openMenu);
    document.querySelector('.sidebar-close').addEventListener('click', closeMenu);
    scrim.addEventListener('click', closeMenu);
    document.addEventListener('keydown', event => {
        if (!document.body.classList.contains('menu-open')) return;
        if (event.key === 'Escape') closeMenu();
        if (event.key === 'Tab') {
            const items = [...sidebar.querySelectorAll('a,button,summary')].filter(el => el.getClientRects().length);
            const first = items[0], last = items[items.length - 1];
            if (event.shiftKey && document.activeElement === first) {event.preventDefault();last.focus();}
            else if (!event.shiftKey && document.activeElement === last) {event.preventDefault();first.focus();}
        }
    });
    document.querySelector('.theme-toggle').addEventListener('click', cycleTheme);
    document.querySelectorAll('[data-theme-choice]').forEach(button => button.addEventListener('click', () => setTheme(button.dataset.themeChoice)));
    const dialog = document.querySelector('.search-dialog');
    const field = document.getElementById('workspace-search');
    const results = document.querySelector('.search-items');
    const links = [...document.querySelectorAll('.side-link')];
    function updateSearch() {
        const query = field.value.toLocaleLowerCase().trim(); results.replaceChildren();
        links.filter(link => link.textContent.toLocaleLowerCase().includes(query)).forEach(link => {
            const item = link.cloneNode(true); item.className = ''; item.removeAttribute('aria-current'); results.append(item);
        });
        document.querySelector('.search-empty').hidden = !!results.children.length;
    }
    function openSearch() { dialog.showModal(); field.value = '';updateSearch();field.focus(); }
    document.querySelector('.search-launch').addEventListener('click', openSearch);
    document.querySelector('.search-close').addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', event => { if (event.target === dialog) {const r=dialog.getBoundingClientRect();if(event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom)dialog.close();} });
    field.addEventListener('input', updateSearch);
    document.addEventListener('keydown', event => {if(event.key==='/' && !['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName) && !dialog.open){event.preventDefault();openSearch();}});
    // Generic tabs: scoped groups keep vendor tabs and result tabs independent.
    document.querySelectorAll('[data-tabs]').forEach(group => {
        const buttons = [...group.querySelectorAll('[data-tab-target]')];
        const panels = [...group.querySelectorAll('[data-tab-panel]')];
        function activate(id) {
            buttons.forEach(button => {const active=button.dataset.tabTarget===id;button.classList.toggle('active',active);button.setAttribute('aria-selected',String(active));button.tabIndex=active?0:-1;});
            panels.forEach(panel => {panel.hidden=panel.dataset.tabPanel!==id;});
        }
        buttons.forEach((button,index) => {
            button.addEventListener('click',()=>activate(button.dataset.tabTarget));
            button.addEventListener('keydown',event=>{if(['ArrowLeft','ArrowRight','Home','End'].includes(event.key)){event.preventDefault();const next=event.key==='Home'?0:event.key==='End'?buttons.length-1:(index+(event.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;activate(buttons[next].dataset.tabTarget);buttons[next].focus();}});
        });
        if(buttons.length)activate(buttons[0].dataset.tabTarget);
        if (location.hash) {const target=document.getElementById(location.hash.slice(1));const panel=target?.closest('[data-tab-panel]');if(panel)activate(panel.dataset.tabPanel);}
        group.querySelectorAll('a[href^="#"]').forEach(link=>link.addEventListener('click',()=>{const panel=document.getElementById(link.hash.slice(1))?.closest('[data-tab-panel]');if(panel)activate(panel.dataset.tabPanel);}));
    });
    document.querySelectorAll('[data-copy-source]').forEach(button=>button.addEventListener('click',()=>workspaceCopy(document.getElementById(button.dataset.copySource).textContent)));
    document.querySelectorAll('[data-download-source]').forEach(button=>button.addEventListener('click',()=>workspaceDownload(document.getElementById(button.dataset.downloadSource).textContent,button.dataset.filename)));
    document.getElementById('export-topology-png')?.addEventListener('click', () => {
        const canvas=document.getElementById('topologyCanvas');const output=document.createElement('canvas');
        output.width=canvas.width;output.height=canvas.height;const context=output.getContext('2d');
        context.fillStyle=getComputedStyle(document.body).backgroundColor;context.fillRect(0,0,output.width,output.height);context.drawImage(canvas,0,0);
        const link=document.createElement('a');link.href=output.toDataURL('image/png');link.download='network-diagram.png';link.click();
    });
    // Protect the viewport from legacy wide tables while preserving their data.
    document.querySelectorAll('.app-content table').forEach(table=>{if(!table.closest('.table-wrap') && !table.parentElement.style.overflowX){const wrapper=document.createElement('div');wrapper.className='table-wrap';table.before(wrapper);wrapper.append(table);}});
    const profile = document.getElementById('profile-form');
    if(profile)profile.addEventListener('submit',async event=>{
        event.preventDefault();const button=document.getElementById('nav-username-save');button.disabled=true;
        try {const response=await fetch('/api/username',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('nav-username').value})});const data=await response.json();if(!response.ok||!data.success)throw Error(data.error||'Unable to save');location.reload();}
        catch(error){document.getElementById('profile-status').textContent=error.message;button.disabled=false;}
    });
});
