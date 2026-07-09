/**
 * Shareable result cards — download PNG, copy link, social share text.
 */
(function (global) {
    const BRAND = '#0061a4';
    const ACCENT = '#7c3aed';
    const SUCCESS = '#10b981';
    const GOLD = '#f59e0b';

    function drawRoundRect(ctx, x, y, w, h, r) {
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y);
        ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r);
        ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h);
        ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r);
        ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();
    }

    function wrapText(ctx, text, x, y, maxWidth, lineHeight, maxLines) {
        const words = (text || '').split(' ');
        let line = '';
        let lines = 0;
        for (let n = 0; n < words.length; n++) {
            const test = line + words[n] + ' ';
            if (ctx.measureText(test).width > maxWidth && n > 0) {
                ctx.fillText(line, x, y);
                line = words[n] + ' ';
                y += lineHeight;
                lines++;
                if (maxLines && lines >= maxLines) return y;
            } else {
                line = test;
            }
        }
        ctx.fillText(line, x, y);
        return y + lineHeight;
    }

    function drawShareCard(canvas, data) {
        const ctx = canvas.getContext('2d');
        const W = 1080, H = 1080;
        canvas.width = W;
        canvas.height = H;

        const grad = ctx.createLinearGradient(0, 0, W, H);
        grad.addColorStop(0, '#0f172a');
        grad.addColorStop(0.5, '#1e293b');
        grad.addColorStop(1, '#0c4a6e');
        ctx.fillStyle = grad;
        ctx.fillRect(0, 0, W, H);

        ctx.fillStyle = 'rgba(255,255,255,0.04)';
        for (let i = 0; i < 6; i++) {
            ctx.beginPath();
            ctx.arc(200 + i * 140, 150 + (i % 3) * 80, 120, 0, Math.PI * 2);
            ctx.fill();
        }

        drawRoundRect(ctx, 60, 60, W - 120, H - 120, 32);
        ctx.fillStyle = 'rgba(15, 23, 42, 0.85)';
        ctx.fill();
        ctx.strokeStyle = 'rgba(255,255,255,0.12)';
        ctx.lineWidth = 2;
        ctx.stroke();

        ctx.fillStyle = '#fff';
        ctx.font = 'bold 36px Inter, Arial, sans-serif';
        ctx.fillText('SubnetMaster AI', 100, 130);

        ctx.fillStyle = 'rgba(255,255,255,0.55)';
        ctx.font = '22px Inter, Arial, sans-serif';
        const badge = data.type === 'ccna' ? 'CCNA EXAM PREP' : 'PACKET TRACER CHALLENGE';
        ctx.fillText(badge, 100, 168);

        const cx = W / 2, cy = 420, r = 150;
        ctx.beginPath();
        ctx.arc(cx, cy, r, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(255,255,255,0.15)';
        ctx.lineWidth = 18;
        ctx.stroke();

        const pct = data.type === 'ccna'
            ? (data.score_pct || 0)
            : Math.round((data.round_score / (data.max_score || 1)) * 100);
        const end = -Math.PI / 2 + (Math.PI * 2 * pct / 100);
        ctx.beginPath();
        ctx.arc(cx, cy, r, -Math.PI / 2, end);
        ctx.strokeStyle = data.type === 'ccna' ? SUCCESS : (data.perfect ? GOLD : ACCENT);
        ctx.lineWidth = 18;
        ctx.lineCap = 'round';
        ctx.stroke();

        ctx.fillStyle = '#fff';
        ctx.font = 'bold 88px Inter, Arial, sans-serif';
        ctx.textAlign = 'center';
        const mainScore = data.type === 'ccna'
            ? `${data.score_pct || 0}%`
            : `${data.round_score || 0}`;
        ctx.fillText(mainScore, cx, cy + 20);

        ctx.font = '28px Inter, Arial, sans-serif';
        ctx.fillStyle = 'rgba(255,255,255,0.65)';
        const sub = data.type === 'ccna'
            ? `Grade ${data.grade || '-'} · ${data.correct}/${data.total}`
            : `/ ${data.max_score || 0} pts`;
        ctx.fillText(sub, cx, cy + 58);
        ctx.textAlign = 'left';

        ctx.fillStyle = '#fff';
        ctx.font = 'bold 40px Inter, Arial, sans-serif';
        let y = 640;
        const title = data.type === 'ccna'
            ? `${(data.mode || 'practice').toUpperCase()} MODE`
            : (data.challenge_title || 'PT Challenge');
        y = wrapText(ctx, title, 100, y, W - 200, 46, 2);

        ctx.fillStyle = 'rgba(255,255,255,0.7)';
        ctx.font = '26px Inter, Arial, sans-serif';
        const meta = [];
        if (data.type === 'ccna' && data.elapsed_display) meta.push(`⏱ ${data.elapsed_display}`);
        if (data.type === 'ccna' && data.beat_the_clock) meta.push('✓ Beat the clock');
        if (data.type === 'pt_challenge') {
            meta.push(`${data.difficulty || ''} · ${data.tasks_passed}/${data.tasks_total} tasks`);
            if (data.base_network) meta.push(data.base_network);
        }
        if (meta.length) {
            wrapText(ctx, meta.join('  ·  '), 100, y + 10, W - 200, 34, 2);
        }

        ctx.fillStyle = BRAND;
        drawRoundRect(ctx, 100, H - 200, W - 200, 72, 16);
        ctx.fill();
        ctx.fillStyle = '#fff';
        ctx.font = 'bold 30px Inter, Arial, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('Can you beat me? → subnetmaster.ai', W / 2, H - 155);
        ctx.textAlign = 'left';

        ctx.fillStyle = 'rgba(255,255,255,0.45)';
        ctx.font = '20px Inter, Arial, sans-serif';
        ctx.fillText(data.player_name || 'SubnetMaster Student', 100, H - 100);
    }

    async function downloadCard(canvas, filename) {
        const link = document.createElement('a');
        link.download = filename || 'subnetmaster-result.png';
        link.href = canvas.toDataURL('image/png');
        link.click();
    }

    async function copyText(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
            return true;
        }
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        return ok;
    }

    function buildShareText(data, url) {
        if (data.type === 'ccna') {
            let t = `I scored ${data.score_pct}% (${data.grade}) on CCNA ${data.mode} mode`;
            if (data.elapsed_display) t += ` in ${data.elapsed_display}`;
            t += ` — ${data.correct}/${data.total} correct.\nCan you beat me?\n${url}`;
            return t;
        }
        return `I scored ${data.round_score}/${data.max_score} pts on "${data.challenge_title}" PT Challenge (${data.difficulty})!\n${data.tasks_passed}/${data.tasks_total} tasks passed — auto-graded in Packet Tracer.\nBeat my score:\n${url}`;
    }

    function socialLinks(url, text) {
        const encUrl = encodeURIComponent(url);
        const encText = encodeURIComponent(text);
        return {
            twitter: `https://twitter.com/intent/tweet?text=${encText}`,
            linkedin: `https://www.linkedin.com/sharing/share-offsite/?url=${encUrl}`,
            whatsapp: `https://wa.me/?text=${encText}`,
            telegram: `https://t.me/share/url?url=${encUrl}&text=${encText}`,
        };
    }

    async function createShare(type, body) {
        const res = await fetch('/api/share', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify(body),
        });
        return res.json();
    }

    function preloadShare(panelEl, url, cardData) {
        if (!panelEl || !url) return;
        const canvas = panelEl.querySelector('.share-canvas');
        const linkInput = panelEl.querySelector('.share-link-input');
        const row = panelEl.querySelector('.share-link-row');
        if (linkInput) linkInput.value = url;
        if (row) row.classList.remove('share-link-row-hidden');
        panelEl.classList.add('share-ready');
        if (canvas && cardData) drawShareCard(canvas, cardData);
        panelEl._shareUrl = url;
        panelEl._cardData = cardData;
    }

    function initSharePanel(panelEl, getDataFn) {
        if (!panelEl) return;

        const canvas = panelEl.querySelector('.share-canvas');
        const linkInput = panelEl.querySelector('.share-link-input');
        const nameInput = panelEl.querySelector('.share-name-input');
        const statusEl = panelEl.querySelector('.share-status');
        let shareUrl = panelEl._shareUrl || '';
        let cardData = panelEl._cardData || null;

        function setStatus(msg, ok) {
            if (!statusEl) return;
            statusEl.textContent = msg;
            statusEl.className = 'share-status ' + (ok ? 'ok' : 'err');
            setTimeout(() => { statusEl.textContent = ''; statusEl.className = 'share-status'; }, 3000);
        }

        async function ensureShare() {
            const base = getDataFn();
            const playerName = nameInput ? nameInput.value.trim() : '';
            const res = await createShare(base.type, {
                type: base.type,
                player_name: playerName,
                payload: base.payload || base,
                challenge_id: base.challenge_id,
                from_session: base.from_session,
            });
            if (!res.success) throw new Error(res.error || 'Share failed');
            shareUrl = res.share_url;
            cardData = { ...res.card_data, player_name: res.player_name };
            if (linkInput) linkInput.value = shareUrl;
            if (canvas) drawShareCard(canvas, cardData);
            return res;
        }

        panelEl.querySelector('.share-create-btn')?.addEventListener('click', async () => {
            try {
                panelEl.classList.add('share-ready');
                const row = panelEl.querySelector('.share-link-row');
                if (row) row.classList.remove('share-link-row-hidden');
                if (!shareUrl) await ensureShare();
                setStatus('Share link ready!', true);
            } catch (e) {
                setStatus(e.message, false);
            }
        });

        panelEl.querySelector('.share-copy-link')?.addEventListener('click', async () => {
            try {
                if (!shareUrl) await ensureShare();
                await copyText(shareUrl);
                setStatus('Link copied!', true);
            } catch (e) {
                setStatus(e.message, false);
            }
        });

        panelEl.querySelector('.share-copy-text')?.addEventListener('click', async () => {
            try {
                if (!shareUrl) await ensureShare();
                await copyText(buildShareText(cardData, shareUrl));
                setStatus('Share text copied!', true);
            } catch (e) {
                setStatus(e.message, false);
            }
        });

        panelEl.querySelector('.share-download')?.addEventListener('click', async () => {
            try {
                if (!shareUrl) await ensureShare();
                await downloadCard(canvas, `subnetmaster-${cardData.type}-${Date.now()}.png`);
                setStatus('Image downloaded!', true);
            } catch (e) {
                setStatus(e.message, false);
            }
        });

        panelEl.querySelectorAll('[data-share-social]').forEach(btn => {
            btn.addEventListener('click', async () => {
                try {
                    if (!shareUrl) await ensureShare();
                    const links = socialLinks(shareUrl, buildShareText(cardData, shareUrl));
                    const key = btn.getAttribute('data-share-social');
                    if (links[key]) window.open(links[key], '_blank', 'noopener,width=600,height=500');
                } catch (e) {
                    setStatus(e.message, false);
                }
            });
        });
    }

    global.ShareCard = {
        drawShareCard,
        downloadCard,
        copyText,
        buildShareText,
        createShare,
        initSharePanel,
        preloadShare,
    };
})(window);