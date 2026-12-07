document.addEventListener('DOMContentLoaded', () => {
    const form=document.getElementById('lab-analysis-form');
    if(!form)return;
    const copy=window.labCopy, file=document.getElementById('lab-pkt-file'), error=document.getElementById('lab-error');
    let report=null;
    const text=(az,en)=>copy.az?az:en;
    form.querySelectorAll('[name=mode]').forEach(radio=>radio.addEventListener('change',()=>{
        for(const [mode,id] of [['reference','reference-upload'],['rubric','rubric-upload']]) {
            const section=document.getElementById(id);section.hidden=radio.value!==mode;section.querySelector('input').required=radio.value===mode;section.querySelector('input').disabled=radio.value!==mode;
        }
        error.hidden=true;
    }));
    const drop=document.getElementById('lab-dropzone');
    drop.addEventListener('dragover',event=>{event.preventDefault();drop.classList.add('drag-over');});
    drop.addEventListener('dragleave',()=>drop.classList.remove('drag-over'));
    drop.addEventListener('drop',event=>{event.preventDefault();drop.classList.remove('drag-over');if(event.dataTransfer.files.length)file.files=event.dataTransfer.files;});
    function node(tag,content,cls) {const element=document.createElement(tag);if(content!==undefined)element.textContent=content;if(cls)element.className=cls;return element;}
    function renderChecks(checks,target,filter='all') {
        target.replaceChildren();
        checks.filter(c=>filter==='all'||c.status===filter).forEach(check=>{
            const row=node('article',undefined,'lab-check-row check-'+check.status),body=node('div');
            body.append(node('small',check.device),node('h3',check.title),node('p',check.detail));
            if(check.points>0)body.append(node('small',`${check.status==='pass'?check.points:0} / ${check.points} ${text('xal','points')}`));
            row.append(body,node('span',copy[check.status]||check.status));target.append(row);
        });
        if(!target.children.length)target.append(node('p',text('Bu filtrə uyğun meyar yoxdur.','No criteria match this filter.'),'muted'));
    }
    function render(data) {
        document.getElementById('lab-analysis-result').hidden=false;
        document.getElementById('lab-result-title').textContent=data.filename;
        document.getElementById('lab-result-description').textContent=copy[data.mode]+(data.coverage.partial?text(' · Lab qismən yoxlanılıb',' · Lab assessed only in part'):'');
        const score=data.score;
        document.getElementById('lab-score-value').textContent=score.percent===null?'—':score.percent;
        document.getElementById('lab-score-unit').textContent=score.percent===null?'':'%';
        document.getElementById('lab-score-gauge').style.setProperty('--score',score.percent||0);
        document.getElementById('lab-score-gauge').classList.toggle('limited',data.coverage.partial);
        document.getElementById('lab-score-label').textContent=copy[data.mode];
        document.getElementById('lab-score-math').textContent=score.percent===null?copy.noScore:`${score.earned} / ${score.possible} × 100 = ${score.percent}%`;
        document.getElementById('lab-score-counts').textContent=`${score.passed} ${text('keçdi','passed')} · ${score.failed} ${text('keçmədi','failed')} · ${score.evaluated} ${text('meyar yoxlanıldı','criteria evaluated')}`;
        document.getElementById('lab-coverage').textContent=`${data.coverage.assessed_devices} / ${data.coverage.total_devices} ${text('cihaz üçün xallı meyar yoxlanılıb','devices with scored checks')} · ${data.coverage.recognized_devices} ${text('cihaz tipi tanınıb','device types recognized')}`;
        document.getElementById('lab-unsupported').textContent=data.coverage.unsupported.length?text('Tam dəstəklənməyən cihazlar: ','Devices without full support: ')+data.coverage.unsupported.map(d=>`${d.name||'—'} (${d.model})`).join(', '):text('Tanına bilməyən cihaz tipi yoxdur.','No unrecognized device types.');
        document.getElementById('lab-check-filter').value='all';renderChecks(data.checks,document.getElementById('lab-check-results'));
        renderChecks(data.diagnostics,document.getElementById('lab-additional-diagnostics'));
        const devices=document.getElementById('lab-device-list');devices.replaceChildren();
        data.devices.forEach(device=>{const item=node('article',undefined,'lab-device-card');item.append(node('h3',`${device.name||'—'} · ${device.model}`),node('small',device.kind));device.interfaces.forEach(i=>item.append(node('p',`${i.name}: ${i.ip||'—'} / ${i.mask||'—'}${i.shutdown?' · shutdown':''}`)));device.networks.forEach(n=>item.append(node('p',`IP ${n.ip||'—'} / ${n.mask||'—'} · Gateway ${n.gateway||'—'}`)));devices.append(item);});
        const limits=document.getElementById('lab-limitations');limits.replaceChildren();
        const azLimits=['Yalnız statik fayl analizi: ping, paket ötürülməsi, DHCP icarəsi və protokolun fəaliyyəti simulyasiya edilmir.','Faiz yalnız göstərilən meyarlara aiddir; rəsmi Packet Tracer activity balı deyil.','IPv6 davranışı, fiziki bağlantılar, xidmətlər və tanınmayan cihazlar ayrıca yoxlanmalıdır.','Referens rejimi bütün funksiyaları deyil, adı uyğun gələn cihazların IPv4/VLAN faktlarını müqayisə edir. Konkret tapşırıq üçün JSON meyarları istifadə et.'];
        (copy.az?azLimits:data.limitations).forEach(limit=>limits.append(node('li',limit)));
        document.getElementById('lab-analysis-result').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
    }
    form.addEventListener('submit',async event=>{
        event.preventDefault();error.hidden=true;document.getElementById('lab-analysis-result').hidden=true;
        if(!file.files[0]||!file.files[0].name.toLowerCase().endsWith('.pkt')){error.textContent=text('Standart .pkt faylı seç.','Choose a standard .pkt file.');error.hidden=false;return;}
        const total=[...form.querySelectorAll('input[type=file]:not(:disabled)')].reduce((sum,input)=>sum+(input.files[0]?.size||0),0);
        if(total>8*1024*1024){error.textContent=text('Faylların cəmi maksimum 8 MB ola bilər.','Total uploads must not exceed 8 MB.');error.hidden=false;return;}
        const button=document.getElementById('lab-analyze-btn'),processing=document.getElementById('lab-processing');button.disabled=true;processing.hidden=false;
        try {const response=await fetch('/api/labs/analyze',{method:'POST',body:new FormData(form)});const data=await response.json();if(!response.ok||!data.success)throw Error(data.error||copy.networkError);report=data;render(data);
            let link=document.getElementById('saved-lab-link');
            if(!link){link=document.createElement('a');link.id='saved-lab-link';link.className='btn-secondary';document.getElementById('lab-analysis-form').append(link);}
            link.href='/labs/history?report='+encodeURIComponent(data.id);
            link.textContent=text('Nəticə tarixçədə saxlanıldı','View saved assessment');}
        catch(exc){error.textContent=exc.message||copy.networkError;error.hidden=false;report=null;}
        finally {button.disabled=false;processing.hidden=true;}
    });
    document.getElementById('lab-check-filter').addEventListener('change',event=>{if(report)renderChecks(report.checks,document.getElementById('lab-check-results'),event.target.value);});
    document.getElementById('lab-download-report').addEventListener('click',()=>{if(report)workspaceDownload(JSON.stringify(report,null,2),'packet-tracer-analysis.json');});
});
