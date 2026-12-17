// pk910 captcha t-prefix extractor (no Playwright, no browser).
// Reads a JSON payload from stdin:
//   { "script": "<captchaScript.php text>", "challenge": "<captchaChallenge.php text>", "callbackName": "pkfcbXYZ" }
// Writes a JSON object to stdout:
//   { "ok": true,  "prefix": "<server-issued t-prefix>" }
//   { "ok": false, "error": "..." }
//
// The faucet uses `provider: "custom"`, which means the final captchaToken
// the client posts to /api/startSession is `t + grecaptcha.getResponse() [+ "@" + ident]`,
// where `t` is a server-issued, per-request prefix embedded into the (obfuscated)
// captchaChallenge.php script. captchaVerify.php (status 0x03) rejects any token
// whose prefix it didn't recently issue, so we cannot just send the bare Google response.
//
// This helper sets up a minimal browser-like sandbox, loads captchaScript.php,
// invokes its captcha factory, intercepts the XHR for the challenge with our
// pre-fetched challenge text, then asks the resulting captcha instance for its
// token while pretending grecaptcha.getResponse() returns a known marker. The
// part of the token before the marker is exactly the prefix `t`.

"use strict";

const stdinChunks = [];
process.stdin.on("data", (c) => stdinChunks.push(c));
process.stdin.on("end", () => {
    let payload;
    try {
        payload = JSON.parse(Buffer.concat(stdinChunks).toString("utf8"));
    } catch (e) {
        writeResult({ ok: false, error: "stdin not valid JSON: " + String(e) });
        return;
    }

    runExtractor(payload).then(
        (out) => writeResult(Object.assign({ ok: true }, out)),
        (err) => writeResult({ ok: false, error: String((err && err.stack) || err) }),
    );
});

function writeResult(obj) {
    try {
        process.stdout.write(JSON.stringify(obj));
    } catch (_) {
        // swallow
    }
}

async function runExtractor({ script, challenge, callbackName }) {
    if (!script || !challenge || !callbackName) {
        throw new Error("missing script/challenge/callbackName");
    }

    const MARKER = "__PK910_GR_RESPONSE_MARKER__";
    const G = globalThis;

    function makeEl() {
        const el = {
            innerHTML: "",
            parentElement: null,
            children: [],
            dataset: {},
        };
        el.appendChild = function (c) {
            if (c) { c.parentElement = el; el.children.push(c); }
            return c;
        };
        el.removeChild = function (c) {
            const i = el.children.indexOf(c);
            if (i >= 0) el.children.splice(i, 1);
            if (c) c.parentElement = null;
            return c;
        };
        el.setAttribute = function () {};
        el.getAttribute = function () { return null; };
        el.addEventListener = function () {};
        el.removeEventListener = function () {};
        return el;
    }

    function defineGlobal(name, value) {
        try {
            Object.defineProperty(G, name, {
                configurable: true,
                enumerable: false,
                writable: true,
                value: value,
            });
        } catch (_) {
            try { G[name] = value; } catch (__) {}
        }
    }

    defineGlobal("window", G);
    defineGlobal("self", G);
    defineGlobal("location", {
        protocol: "https:",
        host: "sepolia-faucet.pk910.de",
        hostname: "sepolia-faucet.pk910.de",
        origin: "https://sepolia-faucet.pk910.de",
        href: "https://sepolia-faucet.pk910.de/",
        pathname: "/",
    });
    defineGlobal("navigator", { userAgent: "Mozilla/5.0", language: "en-US" });
    G.localStorage = {
        _d: {},
        getItem: function (k) { return this._d[k] == null ? null : this._d[k]; },
        setItem: function (k, v) { this._d[k] = String(v); },
        removeItem: function (k) { delete this._d[k]; },
    };

    G.document = {
        head: makeEl(),
        body: makeEl(),
        documentElement: makeEl(),
        createElement: function () { return makeEl(); },
        querySelector: function () { return null; },
        querySelectorAll: function () { return []; },
        addEventListener: function () {},
    };

    let activeProvider = null;
    let activeSitekey = null;
    let activeIsInvisible = false;

    function makeStub(name) {
        return {
            render: function (el, opts) {
                activeProvider = name;
                if (opts && typeof opts === "object") {
                    activeSitekey = String(opts.sitekey || opts.siteKey || "") || activeSitekey;
                    if (opts.size === "invisible" || opts.isInvisible) activeIsInvisible = true;
                }
                return 1;
            },
            getResponse: function () { return MARKER; },
            ready: function (cb) { if (typeof cb === "function") cb(); },
            execute: function () {},
            reset: function () {},
            remove: function () {},
        };
    }
    G.grecaptcha = makeStub("recaptcha");
    G.hcaptcha = makeStub("hcaptcha");
    G.turnstile = makeStub("turnstile");

    G.__pk910_injected_challenge = challenge;
    G.XMLHttpRequest = function () {
        const xhr = this;
        const listeners = {};
        xhr.responseText = "";
        xhr.addEventListener = function (name, cb) { listeners[name] = cb; };
        xhr.open = function () {};
        xhr.send = function () {
            queueMicrotask(function () {
                xhr.responseText = G.__pk910_injected_challenge;
                if (listeners.load) {
                    try { listeners.load(); } catch (_) {}
                }
            });
        };
    };

    let captchaLoader = null;
    Object.defineProperty(G, callbackName, {
        configurable: true,
        enumerable: false,
        writable: true,
        value: function (loader) { captchaLoader = loader; },
    });

    // `import(...)` is syntax; we can't shim it from a global. The challenge only invokes it
    // from notifyTokenFn (after a real reCAPTCHA solve), which never fires in our sandbox.

    try {
        // captchaScript.php is itself a self-invoking IIFE that registers the loader.
        const evalGlobal = (0, eval); // indirect eval -> global scope
        evalGlobal(script);
    } catch (e) {
        throw new Error("captchaScript.php eval failed: " + ((e && e.message) || e));
    }
    if (!captchaLoader || typeof captchaLoader.createCaptcha !== "function") {
        throw new Error("captcha loader did not register (callbackName=" + callbackName + ")");
    }

    let inst;
    try {
        inst = captchaLoader.createCaptcha({});
    } catch (e) {
        throw new Error("createCaptcha threw: " + ((e && e.message) || e));
    }
    if (!inst || typeof inst.getToken !== "function") {
        throw new Error("createCaptcha returned no .getToken()");
    }

    // Let the challenge XHR mock fire and the chained .then(eval(challenge)) finish.
    // Promises in Node's micro-task queue resolve via setImmediate scheduling.
    for (let i = 0; i < 80; i++) {
        await new Promise((res) => setImmediate(res));
        let tok;
        try { tok = inst.getToken(); } catch (_) { tok = null; }
        const s = tok == null ? "" : String(tok);
        const idx = s.indexOf(MARKER);
        if (idx >= 0) {
            return {
                prefix: s.substring(0, idx),
                provider: activeProvider || "recaptcha",
                sitekey: activeSitekey || "",
                isInvisible: !!activeIsInvisible,
            };
        }
        if (s && s !== "Loading captcha...") {
            // Token returned without marker — unexpected shape; fail loudly.
            if (i > 5 && !s.includes("Loading")) {
                throw new Error("getToken returned no marker; got '" + s.substring(0, 80) + "'");
            }
        }
    }
    throw new Error("timed out waiting for getToken() to resolve challenge");
}
