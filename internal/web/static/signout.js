// Goes on once every application has been told, or after five seconds.
const next = document.getElementById('next');
const frames = [...document.querySelectorAll('iframe')];
const told = frames.map(f => new Promise(done => { f.onload = f.onerror = done; }));
await Promise.race([Promise.all(told), new Promise(done => setTimeout(done, 5000))]);
if (next) location.replace(next.href);
