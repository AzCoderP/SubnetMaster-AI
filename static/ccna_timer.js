/**
 * CCNA quiz timers
 * - countdown: Exam mode (time limit)
 * - stopwatch: Practice / Adaptive (elapsed time)
 */
function formatDuration(totalSec) {
    const s = Math.max(0, Math.floor(totalSec));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (h > 0) return `${h}:${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
    return `${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
}

function initCcnaTimer(config) {
    const el = document.getElementById('quiz-timer');
    if (!el) return null;

    const type = config.timerType || 'stopwatch';
    const startedAt = config.startedAt || Math.floor(Date.now() / 1000);
    const limitSec = config.limitSec || null;
    const onExpire = config.onExpire || null;

    let intervalId = null;

    function tick() {
        const now = Math.floor(Date.now() / 1000);
        const elapsed = now - startedAt;

        if (type === 'countdown' && limitSec) {
            const remaining = Math.max(0, limitSec - elapsed);
            el.textContent = formatDuration(remaining);
            el.classList.toggle('timer-warning', remaining <= 300 && remaining > 60);
            el.classList.toggle('timer-danger', remaining <= 60);
            if (remaining <= 0) {
                clearInterval(intervalId);
                el.textContent = '00:00';
                el.classList.add('timer-danger');
                if (onExpire) onExpire();
            }
        } else {
            el.textContent = formatDuration(elapsed);
        }
    }

    tick();
    intervalId = setInterval(tick, 1000);
    return { stop: () => clearInterval(intervalId), getElapsed: () => Math.floor(Date.now() / 1000) - startedAt };
}