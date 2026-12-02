// Web Worker solving the proof-of-work challenge without freezing the UI.
// Usage: const worker = new Worker('/pow-worker.js'); worker.postMessage(challenge); worker.onmessage = (e) => replayWith(e.data);
self.onmessage = async ({ data: challenge }) => {
    const difficulty = Number(challenge.split('.')[1]);
    const encoder = new TextEncoder();

    for (let solution = 0; ; solution++) {
        const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(challenge + solution)));
        if (hasLeadingZeroBits(hash, difficulty)) {
            self.postMessage(String(solution));
            return;
        }
    }
};

function hasLeadingZeroBits(hash, bits) {
    const bytes = Math.floor(bits / 8);
    for (let i = 0; i < bytes; i++) {
        if (hash[i] !== 0) return false;
    }
    const rest = bits % 8;
    return rest === 0 || (hash[bytes] >> (8 - rest)) === 0;
}
